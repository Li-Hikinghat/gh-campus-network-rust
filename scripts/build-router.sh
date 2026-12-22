#!/bin/sh
# 交叉编译到 CMCC X3002-MB / MT7981 / aarch64 Cortex-A53 / musl 静态二进制。
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
rustup target add aarch64-unknown-linux-musl
mkdir -p bin
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes -C target-cpu=cortex-a53" \
  cargo build --release --target aarch64-unknown-linux-musl
cp target/aarch64-unknown-linux-musl/release/campusnet bin/campusnet-aarch64_cortex-a53
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes -C target-cpu=cortex-a53 -C strip=symbols" \
  CARGO_TARGET_DIR=target/stripped \
  cargo build --release --target aarch64-unknown-linux-musl
cp target/stripped/aarch64-unknown-linux-musl/release/campusnet bin/campusnet-aarch64_cortex-a53-stripped
file bin/campusnet-aarch64_cortex-a53 bin/campusnet-aarch64_cortex-a53-stripped
