#!/bin/sh
# Builds zetlyn-relay for the server (x86_64 Linux, glibc) in Docker: dist/amd64/zetlyn-relay.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$here/dist/amd64"
docker run --rm --platform linux/amd64 -v "$here":/src -w /src -e CARGO_TARGET_DIR=/src/target-linux rust:1-bookworm \
  sh -c 'cargo build --release --locked && cp target-linux/release/zetlyn-relay dist/amd64/'
ls -la "$here/dist/amd64/zetlyn-relay"
