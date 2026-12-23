# gevp-conformance image: the four implementations of the Gravit Verifier with
# their toolchains, so the suite and the differential runs (claims A-007 and
# A-008 on agoranet.work) repeat with one command and nothing installed but Docker.
#
#   docker build -f conformance/Dockerfile -t gevp-conformance .
#   docker run --rm gevp-conformance                     # suite on all four
#   docker run --rm gevp-conformance --impl=rust         # one implementation
#   # A-008: build from commit f385c79 (see conformance/README.md), then
#   docker run --rm --entrypoint sh gevp-conformance -c \
#     "python tools/difftest_mandate_runner.py . 300101 300102 2 /tmp/s.jsonl edge-revoked && \
#      python tools/difftest_compare.py reports/difftest-edge-2026-12-20/edge-revoked-seeds.jsonl.gz /tmp/s.jsonl"
FROM rust:1.89.0-bookworm AS rust
FROM golang:1.24.6-bookworm AS go
FROM node:22.18.0-bookworm-slim AS node

FROM python:3.12.11-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=go /usr/local/go /usr/local/go
COPY --from=node /usr/local/bin/node /usr/local/bin/node
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/go/bin:$PATH GOFLAGS=-buildvcs=false
WORKDIR /verifier
COPY . .
RUN pip install --no-cache-dir -e . \
 && cd rust && cargo build --release --example replay \
 && cd ../go && go build -o .difftest-replay ./cmd/replay && go build -o .conformance-replay ./cmd/replay
ENTRYPOINT ["conformance-test"]
CMD ["--impl=all"]
