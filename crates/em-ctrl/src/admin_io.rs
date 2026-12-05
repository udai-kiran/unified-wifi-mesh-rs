// SPDX-License-Identifier: Apache-2.0

//! The controller's local admin socket and blocking save task (0014 D16).

use std::fs::{self, Permissions};
use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use em_cmd::admin::{
    AdminReply, AdminRequest, ErrorCode, MAX_REQUEST_LEN, decode_request, encode_reply,
};
use em_db::{WriteError, WriteOutcome};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use crate::admin::SaveJob;

/// One input from the admin socket task to the role actor (0014 D16, erratum E7 M7, M8).
pub(crate) enum AdminInput {
    /// A parsed admin request; the actor answers on `reply` now or after the save
    /// (0014 D16, erratum E7 M7, M8).
    Request {
        /// The request to serve in the actor's pass (0014 D16, erratum E7 M7, M8).
        request: AdminRequest,
        /// Returns the actor's answer (0014 D16, erratum E7 M7, M8).
        reply: oneshot::Sender<AdminReply>,
    },
    /// A save the actor started has finished in the blocking task (0014 D16, erratum E7 M7, M8).
    Saved {
        /// The original save job (0014 D16, erratum E7 M7, M8).
        job: SaveJob,
        /// The outcome of the write (0014 D16, erratum E7 M7, M8).
        result: Result<WriteOutcome, WriteError>,
    },
}

/// Max concurrent admin connections (0014 D16).
pub(crate) const MAX_CONNECTIONS: usize = 4;

/// Bounds descriptors held by lingering peers. Drains do not count toward `MAX_CONNECTIONS`.
const MAX_DRAINS: usize = 16;

/// Time allowed to read one request (0014 D16).
pub(crate) const READ_LIMIT: Duration = Duration::from_secs(2);

/// Maximum number of unread bytes to discard after sending an admin reply (0014 D16).
const DRAIN_LIMIT: u64 = 64 * 1024;

/// Probes an existing socket before removing it as stale, then binds with mode 0660
/// (0014 D16, erratum E7). Only a refused connection counts as stale; any other probe error is
/// fatal and keeps the path. The probe is a blocking connect, which could wait if a live
/// listener's backlog is full (0014 D16, erratum E7).
/// Two controllers starting at the same instant can still race between the probe and bind.
///
/// # Errors
/// Returns `AddrInUse` if the probe connects. Only a refused connection causes removal of the
/// existing socket; any other probe error, an existing non-socket path, or a filesystem or bind
/// failure is fatal to the caller (0014 D16, erratum E7).
pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "admin socket is in use by a running process",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                }
                Err(error) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("cannot probe the existing admin socket: {error}"),
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "admin socket path exists and is not a socket",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// Serves admin connections and serializes reset-file writes (0014 D16, erratum E7).
/// An accept error pauses new accepts for 100 ms while other work continues.
///
/// On return, dropping the sole application sender signals the actor to stop. Dropping the
/// connection task sets aborts pending reads, replies, and drains. An in-flight blocking write
/// runs to completion and its result is discarded. If a write task panics, the actor's save stays
/// in flight.
#[allow(
    clippy::disallowed_methods,
    reason = "0014 D16, erratum E7: the admin socket I/O task sets the retry deadline"
)]
pub(crate) async fn serve(
    listener: UnixListener,
    sender: mpsc::Sender<AdminInput>,
    mut saves: mpsc::UnboundedReceiver<SaveJob>,
    reset_file: PathBuf,
    admin_uid: Option<u32>,
    stop: impl Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut reading = JoinSet::new();
    let mut replying = JoinSet::new();
    let mut draining = JoinSet::new();
    let mut writing = JoinSet::new();
    let mut reset_file = Some(reset_file);
    let mut saves_open = true;
    let mut accept_pause = None;

    loop {
        tokio::select! {
            () = &mut stop => return,
            connection = listener.accept(), if accept_pause.is_none() && reading.len() + replying.len() < MAX_CONNECTIONS => {
                match connection {
                    Ok((mut stream, _)) => {
                        reading.spawn(async move {
                            let result = read_request(&mut stream, admin_uid).await;
                            (stream, result)
                        });
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not accept admin connection");
                        accept_pause = Some(Instant::now() + Duration::from_millis(100));
                    }
                }
            }
            () = async {
                if let Some(deadline) = accept_pause {
                    sleep_until(deadline).await;
                }
            }, if accept_pause.is_some() => {
                accept_pause = None;
            }
            read = reading.join_next(), if !reading.is_empty() => {
                match read {
                    Some(Ok((stream, Ok(request)))) => {
                        let (tx, rx) = oneshot::channel();
                        if sender.send(AdminInput::Request { request, reply: tx }).await.is_err() {
                            return;
                        }
                        replying.spawn(async move {
                            let reply = rx.await.unwrap_or(AdminReply::Error(ErrorCode::Internal));
                            write_reply(stream, &reply).await
                        });
                    }
                    Some(Ok((stream, Err(Some(code))))) => {
                        replying.spawn(async move { write_reply(stream, &AdminReply::Error(code)).await });
                    }
                    Some(Ok((_, Err(None)))) => tracing::debug!("admin connection closed without a reply"),
                    Some(Err(error)) => tracing::debug!(%error, "admin read task failed"),
                    None => {}
                }
            }
            reply = replying.join_next(), if !replying.is_empty() => {
                if let Some(Ok(stream)) = reply.filter(|_| draining.len() < MAX_DRAINS) {
                    draining.spawn(drain_reply(stream));
                }
            }
            _ = draining.join_next(), if !draining.is_empty() => {}
            save = saves.recv(), if saves_open => {
                if let Some(job) = save {
                    if let Some(path) = reset_file.take() {
                        writing.spawn_blocking(move || {
                            let result = em_db::write_reset_file(&path, &job.bytes, &job.expected);
                            (path, job, result)
                        });
                    } else {
                        let result = Err(WriteError::Write(io::Error::other("a save is already running")));
                        if sender.send(AdminInput::Saved { job, result }).await.is_err() {
                            return;
                        }
                    }
                } else {
                    saves_open = false;
                }
            }
            write = writing.join_next(), if !writing.is_empty() => {
                match write {
                    Some(Ok((path, job, result))) => {
                        reset_file = Some(path);
                        if sender.send(AdminInput::Saved { job, result }).await.is_err() {
                            return;
                        }
                    }
                    Some(Err(_)) => tracing::error!("admin save task panicked"),
                    None => {}
                }
            }
        }
    }
}

/// Checks the peer UID and decodes one bounded line (0014 D16).
/// An error without a code closes the connection without a reply.
#[allow(
    clippy::disallowed_methods,
    reason = "0014 D16: admin socket reads have a time limit"
)]
async fn read_request(
    stream: &mut UnixStream,
    admin_uid: Option<u32>,
) -> Result<AdminRequest, Option<ErrorCode>> {
    if !stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == 0 || Some(cred.uid()) == admin_uid)
    {
        return Err(Some(ErrorCode::Forbidden));
    }

    let mut bytes = Vec::new();
    let mut reader =
        BufReader::with_capacity(MAX_REQUEST_LEN + 1, stream.take(MAX_REQUEST_LEN as u64 + 1));
    match tokio::time::timeout(READ_LIMIT, reader.read_until(b'\n', &mut bytes)).await {
        Ok(Ok(_)) => decode_request(&bytes).map_err(|_| Some(ErrorCode::BadRequest)),
        Ok(Err(error)) => {
            tracing::debug!(%error, "could not read admin request");
            Err(None)
        }
        Err(_) => Err(None),
    }
}

/// Writes one encoded reply, half-closes the write side, and returns the stream for draining
/// (0014 D16, erratum E8 item 9).
async fn write_reply(mut stream: UnixStream, reply: &AdminReply) -> UnixStream {
    if let Err(error) = stream.write_all(encode_reply(reply).as_bytes()).await {
        tracing::debug!(%error, "could not write admin reply");
    }
    if let Err(error) = stream.shutdown().await {
        tracing::debug!(%error, "could not shut down admin reply write side");
    }
    stream
}

/// Discards unread input within byte and time limits before closing (0014 D16, erratum E8 item 9).
/// Closing an `AF_UNIX` stream with unread data can reset the peer before it reads the reply.
#[allow(
    clippy::disallowed_methods,
    reason = "0014 D16: the admin socket task bounds the time spent discarding unread bytes"
)]
async fn drain_reply(stream: UnixStream) {
    let _ = tokio::time::timeout(
        READ_LIMIT,
        tokio::io::copy(&mut stream.take(DRAIN_LIMIT), &mut tokio::io::sink()),
    )
    .await;
}

/// Direct socket-task tests with the test acting as the controller (0014 D16).
#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "socket tests use deadlines to bound waits"
)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;

    /// A unique socket and reset-file directory for one test.
    struct TestDir(PathBuf);

    impl TestDir {
        /// Creates the directory using the process ID and a per-process counter.
        fn new() -> Self {
            static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "em-admin-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        /// Reads the test process UID from a file it created.
        fn uid(&self) -> u32 {
            let path = self.0.join("uid");
            fs::write(&path, []).unwrap();
            fs::metadata(path).unwrap().uid()
        }

        /// Returns the socket pathname.
        fn socket(&self) -> PathBuf {
            self.0.join("admin.sock")
        }

        /// Returns the reset-file pathname.
        fn reset_file(&self) -> PathBuf {
            self.0.join("Reset.json")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    /// A running socket task and the fake actor's channel endpoints.
    struct Server {
        inputs: mpsc::Receiver<AdminInput>,
        saves: mpsc::UnboundedSender<SaveJob>,
        stop: oneshot::Sender<()>,
        task: JoinHandle<()>,
    }

    impl Server {
        /// Starts serving with the selected admin UID.
        fn start(dir: &TestDir, admin_uid: Option<u32>) -> Self {
            let listener = bind(&dir.socket()).unwrap();
            let (sender, inputs) = mpsc::channel(MAX_CONNECTIONS);
            let (saves, jobs) = mpsc::unbounded_channel();
            let (stop, stopped) = oneshot::channel();
            let task = tokio::spawn(serve(
                listener,
                sender,
                jobs,
                dir.reset_file(),
                admin_uid,
                async {
                    let _ = stopped.await;
                },
            ));
            Self {
                inputs,
                saves,
                stop,
                task,
            }
        }

        /// Receives the next input with a deadline so regressions fail instead of hanging.
        async fn next_input(&mut self) -> AdminInput {
            timeout(READ_LIMIT, self.inputs.recv())
                .await
                .unwrap()
                .unwrap()
        }

        /// Verifies the parsed request, then sends the fake actor's reply.
        async fn answer_profiles(&mut self) {
            let AdminInput::Request { request, reply } = self.next_input().await else {
                panic!("expected an admin request");
            };
            assert_eq!(request, AdminRequest::Profiles);
            reply.send(AdminReply::Profiles(vec!["a".into()])).unwrap();
        }

        /// Stops the socket task and verifies it dropped the application's sender.
        async fn stop(self) {
            let Self {
                mut inputs,
                stop,
                task,
                ..
            } = self;
            stop.send(()).unwrap();
            timeout(READ_LIMIT, task).await.unwrap().unwrap();
            assert!(inputs.recv().await.is_none());
        }
    }

    /// Opens a client connection and writes the supplied request bytes.
    async fn request(dir: &TestDir, bytes: &[u8]) -> UnixStream {
        let mut client = UnixStream::connect(dir.socket()).await.unwrap();
        client.write_all(bytes).await.unwrap();
        client
    }

    /// Reads the entire reply through EOF.
    async fn read_reply(mut client: UnixStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        timeout(READ_LIMIT * 2, client.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        bytes
    }

    /// Verifies a live listener keeps accepting connections (0014 D16, erratum E7).
    #[tokio::test]
    async fn bind_preserves_live_socket() {
        let dir = TestDir::new();
        let path = dir.socket();
        let listener = UnixListener::bind(&path).unwrap();

        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        // Drain the probe before accepting the connection opened after bind returns.
        drop(
            timeout(READ_LIMIT, listener.accept())
                .await
                .unwrap()
                .unwrap(),
        );
        let _client = UnixStream::connect(&path).await.unwrap();
        timeout(READ_LIMIT, listener.accept())
            .await
            .unwrap()
            .unwrap();
    }

    /// Verifies a failed live-socket probe leaves its path in place (0014 D16, erratum E7).
    #[tokio::test]
    async fn bind_preserves_socket_on_permission_denied_probe() {
        let dir = TestDir::new();
        // Mode 000 denies connects for non-root users. Root bypasses the permission check.
        if dir.uid() == 0 || std::env::var("USER").is_ok_and(|user| user == "root") {
            return;
        }
        let path = dir.socket();
        let _listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();

        // Decide the skip before calling bind: some environments permit the connect
        // despite mode 000, and then this case cannot be produced.
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return;
        }
        let error = bind(&path).expect_err("a live socket that cannot be probed must be kept");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
    }

    /// Verifies the socket mode and connectivity after replacing a stale listener
    /// (0014 D16, erratum E7).
    #[tokio::test]
    async fn bind_replaces_stale_socket() {
        let dir = TestDir::new();
        let path = dir.socket();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let _client = UnixStream::connect(&path).await.unwrap();
        timeout(READ_LIMIT, listener.accept())
            .await
            .unwrap()
            .unwrap();
    }

    /// Verifies a regular file survives a failed bind (B2).
    #[tokio::test]
    async fn bind_preserves_regular_file() {
        let dir = TestDir::new();
        let path = dir.socket();
        fs::write(&path, b"keep me").unwrap();
        assert_eq!(
            bind(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(path).unwrap(), b"keep me");
    }

    /// Verifies an allowed client's typed request and exact reply (S1).
    #[tokio::test]
    async fn allowed_request_reaches_actor() {
        let dir = TestDir::new();
        let mut server = Server::start(&dir, Some(dir.uid()));
        let client = request(&dir, b"em-admin/1 profiles\n").await;
        server.answer_profiles().await;
        let expected = encode_reply(&AdminReply::Profiles(vec!["a".into()]));
        assert_eq!(read_reply(client).await, expected.as_bytes());
        server.stop().await;
    }

    /// Verifies an unauthorized peer gets a reply without sending a request (S2).
    #[tokio::test]
    async fn unauthorized_peer_is_rejected_before_read() {
        let dir = TestDir::new();
        // Root is always allowed, so this case requires a non-root test process.
        if dir.uid() == 0 {
            return;
        }
        let server = Server::start(&dir, None);
        let client = UnixStream::connect(dir.socket()).await.unwrap();
        assert_eq!(read_reply(client).await, b"em-admin/1 err forbidden\n");
        server.stop().await;
    }

    /// Verifies a request already sent by an unauthorized peer cannot reset its reply (0014 D16).
    #[tokio::test]
    async fn unauthorized_peer_with_a_request_gets_the_forbidden_reply() {
        let dir = TestDir::new();
        // Root is always allowed, so this case requires a non-root test process.
        if dir.uid() == 0 {
            return;
        }
        let server = Server::start(&dir, None);
        let mut client = request(&dir, b"em-admin/1 profiles\n").await;
        client.shutdown().await.unwrap();
        assert_eq!(read_reply(client).await, b"em-admin/1 err forbidden\n");
        server.stop().await;
    }

    /// Verifies unread bytes from an over-long request cannot reset its error reply (0014 D16).
    #[tokio::test]
    async fn over_long_request_gets_the_bad_request_reply() {
        let dir = TestDir::new();
        let server = Server::start(&dir, Some(dir.uid()));
        let mut bytes = vec![b'a'; MAX_REQUEST_LEN + 200];
        bytes.push(b'\n');
        let mut client = request(&dir, &bytes).await;
        client.shutdown().await.unwrap();
        assert_eq!(read_reply(client).await, b"em-admin/1 err bad-request\n");
        server.stop().await;
    }

    /// Verifies error replies drain unread input and free slots while peers linger (0014 D16, erratum E8 item 9).
    #[tokio::test]
    async fn lingering_peers_do_not_block_an_authorized_request() {
        let dir = TestDir::new();
        let uid = dir.uid();
        let mut server = Server::start(&dir, Some(uid));
        // Over-long requests leave unread input for the same drain used after a forbidden reply.
        let mut bytes = vec![b'a'; MAX_REQUEST_LEN + 10];
        bytes.push(b'\n');
        let mut lingering = Vec::new();
        timeout(READ_LIMIT / 2, async {
            const BAD_REQUEST: &[u8] = b"em-admin/1 err bad-request\n";
            for _ in 0..MAX_CONNECTIONS {
                let mut client = request(&dir, &bytes).await;
                let mut reply = [0; BAD_REQUEST.len()];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, BAD_REQUEST);
                lingering.push(client);
            }
        })
        .await
        .expect("timed out setting up lingering peers");

        timeout(READ_LIMIT / 2, async {
            let mut client = request(&dir, b"em-admin/1 profiles\n").await;
            client.shutdown().await.unwrap();
            server.answer_profiles().await;
            let expected = encode_reply(&AdminReply::Profiles(vec!["a".into()]));
            assert_eq!(read_reply(client).await, expected.as_bytes());
        })
        .await
        .expect("lingering peers blocked the profiles request");
        timeout(READ_LIMIT, server.stop())
            .await
            .expect("server stop timed out with lingering peers");
        drop(lingering);
    }

    /// Verifies an invalid request receives an error without reaching the actor (S3).
    #[tokio::test]
    async fn malformed_request_is_rejected() {
        let dir = TestDir::new();
        let server = Server::start(&dir, Some(dir.uid()));
        let client = request(&dir, b"em-admin/1 wrong-verb\n").await;
        assert_eq!(read_reply(client).await, b"em-admin/1 err bad-request\n");
        server.stop().await;
    }

    /// Verifies a silent client times out without delaying another client's request (S4).
    #[tokio::test]
    async fn silent_connection_times_out_without_blocking_others() {
        let dir = TestDir::new();
        let mut server = Server::start(&dir, Some(dir.uid()));
        let started = Instant::now();
        let silent = UnixStream::connect(dir.socket()).await.unwrap();
        let client = request(&dir, b"em-admin/1 profiles\n").await;
        server.answer_profiles().await;
        let expected = encode_reply(&AdminReply::Profiles(vec!["a".into()]));
        assert_eq!(read_reply(client).await, expected.as_bytes());
        assert_eq!(read_reply(silent).await, b"");
        assert!(started.elapsed() >= READ_LIMIT);
        server.stop().await;
    }

    /// Verifies two successive durable saves and the returned job bytes (S5).
    #[tokio::test]
    async fn successive_saves_reuse_reset_path() {
        let dir = TestDir::new();
        let path = dir.reset_file();
        let initial = include_bytes!("../../em-db/tests/data/Reset-em-rs.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        fs::write(&path, initial).unwrap();
        let mut server = Server::start(&dir, Some(dir.uid()));
        let mut expected = initial.to_vec();

        for whitespace in *b" \n" {
            let bytes = [expected.as_slice(), &[whitespace]].concat();
            assert!(server.saves.send(SaveJob { bytes, expected }).is_ok());
            let AdminInput::Saved { job, result } = server.next_input().await else {
                panic!("expected a save completion");
            };
            assert!(matches!(result, Ok(WriteOutcome::Durable)), "{result:?}");
            assert_eq!(fs::read(&path).unwrap(), job.bytes);
            assert_eq!(
                job.bytes.strip_suffix(&[whitespace]),
                Some(job.expected.as_slice())
            );
            expected = job.bytes;
        }
        server.stop().await;
    }

    /// Verifies stop returns even after the actor closes the save channel (S6).
    #[tokio::test]
    async fn stop_drops_application_sender() {
        let dir = TestDir::new();
        let Server {
            mut inputs,
            saves,
            stop,
            task,
        } = Server::start(&dir, Some(dir.uid()));
        drop(saves);
        stop.send(()).unwrap();
        timeout(READ_LIMIT, task).await.unwrap().unwrap();
        assert!(inputs.recv().await.is_none());
    }

    /// Verifies the fifth request waits until one of the four connections closes (S7).
    #[tokio::test(start_paused = true)]
    async fn fifth_connection_waits_for_a_slot() {
        let dir = TestDir::new();
        let mut server = Server::start(&dir, Some(dir.uid()));
        let mut silent = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            silent.push(UnixStream::connect(dir.socket()).await.unwrap());
        }
        let waiting = request(&dir, b"em-admin/1 profiles\n").await;
        assert!(timeout(READ_LIMIT / 4, server.inputs.recv()).await.is_err());

        drop(silent.pop().unwrap());
        // The other silent clients still have at least half their read limit left.
        let expected = encode_reply(&AdminReply::Profiles(vec!["a".into()]));
        timeout(READ_LIMIT / 4, async {
            server.answer_profiles().await;
            assert_eq!(read_reply(waiting).await, expected.as_bytes());
        })
        .await
        .unwrap();
        server.stop().await;
    }
}
