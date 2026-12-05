// SPDX-License-Identifier: Apache-2.0

use super::*;

const ORIGINAL: &[u8] = b"original with distinctive-save-passphrase";
const UPDATED: &[u8] = b"updated with distinctive-save-passphrase";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Read,
    Remove,
    Create,
    WriteAndSync,
    Rename,
    SyncDir,
}

struct FailingFs {
    fail_at: Step,
    original: Vec<u8>,
    temp: Option<Vec<u8>>,
    removes: usize,
}

impl FailingFs {
    fn new(fail_at: Step) -> Self {
        Self {
            fail_at,
            original: ORIGINAL.to_vec(),
            temp: Some(b"stale".to_vec()),
            removes: 0,
        }
    }

    fn check(&self, step: Step) -> io::Result<()> {
        if self.fail_at == step {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(())
    }
}

impl SaveFs for FailingFs {
    type Temp = ();

    fn read_bounded(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        assert_eq!(path, Path::new("Reset.json"));
        self.check(Step::Read)?;
        Ok(self.original.as_slice().to_vec())
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        assert_eq!(path, Path::new("./.Reset.json.em-rs-save"));
        self.removes += 1;
        self.check(Step::Remove)?;
        self.temp
            .take()
            .map(|_| ())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn create_new_0600(&mut self, path: &Path) -> io::Result<()> {
        assert_eq!(path, Path::new("./.Reset.json.em-rs-save"));
        assert!(self.temp.is_none());
        self.check(Step::Create)?;
        self.temp = Some(Vec::new());
        Ok(())
    }

    fn write_all_sync(&mut self, (): (), bytes: &[u8]) -> io::Result<()> {
        self.temp.as_mut().unwrap().extend_from_slice(bytes);
        self.check(Step::WriteAndSync)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        assert_eq!(from, Path::new("./.Reset.json.em-rs-save"));
        assert_eq!(to, Path::new("Reset.json"));
        self.check(Step::Rename)?;
        self.original = self.temp.take().unwrap();
        Ok(())
    }

    fn sync_dir(&mut self, path: &Path) -> io::Result<()> {
        assert_eq!(path, Path::new("."));
        self.check(Step::SyncDir)
    }
}

#[test]
fn failures_before_rename_preserve_original_and_clean_up() {
    for step in [
        Step::Read,
        Step::Remove,
        Step::Create,
        Step::WriteAndSync,
        Step::Rename,
    ] {
        let mut fs = FailingFs::new(step);
        let error = write_with(&mut fs, Path::new("Reset.json"), UPDATED, ORIGINAL).unwrap_err();
        assert_eq!(fs.original, ORIGINAL, "{step:?}");
        match step {
            Step::Read => {
                assert!(matches!(error, WriteError::Read(_)));
                assert_eq!(fs.removes, 0);
            }
            Step::Remove => {
                assert!(matches!(error, WriteError::Write(_)));
                assert_eq!(fs.removes, 1);
            }
            _ => {
                assert!(matches!(error, WriteError::Write(_)));
                assert_eq!(fs.removes, 2);
                assert!(fs.temp.is_none(), "{step:?}");
            }
        }
        assert!(!format!("{error:?} {error}").contains("distinctive-save-passphrase"));
    }
}

#[test]
fn directory_flush_failure_keeps_replacement() {
    let mut fs = FailingFs::new(Step::SyncDir);
    let outcome = write_with(&mut fs, Path::new("Reset.json"), UPDATED, ORIGINAL).unwrap();
    assert!(matches!(outcome, WriteOutcome::NotFlushed(error)
        if error.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(fs.original, UPDATED);
    assert!(fs.temp.is_none());
    assert_eq!(fs.removes, 1);
}
