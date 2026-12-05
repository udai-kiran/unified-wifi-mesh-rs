# S0, S1, S2 and Phase A (HARNESS_MODE=s2a) harness image (docs/0011 D4, docs/0012 D8, docs/0013 D10, docs/0014 D11/D13). Build context: the repository root.
#   docker build -f docker/Dockerfile .

# Stage A: ieee1905-rs at a pinned commit, fetched by hash. Needs Rust >= 1.91 (str::floor_char_boundary, 0011 erratum E1).
FROM rust:1.91-slim-bookworm AS ieee1905-build
ARG IEEE1905_COMMIT=a6443225db82f7e8aed1c29644d2ed0b947b4d6e
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates
WORKDIR /src
RUN git init -q . \
    && git fetch -q --depth 1 https://github.com/rdkcentral/ieee1905-rs "${IEEE1905_COMMIT}" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "${IEEE1905_COMMIT}"
# Default features only: no rbus, so no clang.
RUN cargo build --release --locked -p ieee1905

# Stage B: the workspace binaries, on the workspace MSRV: the S0 probe and the S1 role processes.
FROM rust:1.85-slim-bookworm AS probe-build
WORKDIR /work
COPY . .
RUN cargo build --release --locked -p em-transport --example alsap_probe
RUN cargo build --release --locked -p em-agent -p em-ctrl -p em-cli

# Runtime: the binaries plus the supervising entrypoint and the role-process control script.
# iproute2 provides tc, which the S2 eviction run uses (0013 D10 check 5).
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && apt-get clean
COPY --from=ieee1905-build /src/target/release/ieee1905 /usr/local/bin/ieee1905
COPY --from=probe-build /work/target/release/examples/alsap_probe /usr/local/bin/alsap_probe
COPY --from=probe-build /work/target/release/em-agent /usr/local/bin/em-agent
COPY --from=probe-build /work/target/release/em-ctrl /usr/local/bin/em-ctrl
COPY --from=probe-build /work/target/release/em-cli /usr/local/bin/em-cli
# The S2 controller reads its NetworkSSIDList from upstream's default path (0013 D2). Test passphrases only.
COPY docker/Reset.json /nvram/Reset.json
COPY docker/Reset-phase-a.json /etc/em-phase-a/Reset.json
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/role-ctl.sh /usr/local/bin/role-ctl
# These accounts stand in for the init script admin setup (note 0014 D16) and are used by run-phase-a.sh.
RUN groupadd -g 1100 emadmin \
    && useradd -M -N -u 1000 -g users -G emadmin -s /usr/sbin/nologin emadmin1 \
    && useradd -M -N -u 1001 -g users -G emadmin -s /usr/sbin/nologin emuser \
    && useradd -M -N -u 1002 -g users -s /usr/sbin/nologin emother \
    && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/role-ctl
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
