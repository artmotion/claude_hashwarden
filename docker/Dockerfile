# Hashwarden build and check environment (the same checks as GitHub CI).
#
# Debian 13 (trixie, glibc) with the official Rust image. Build it with
# _build.bat / _build.sh, run the checks with _start.bat / _start.sh.
ARG RUST_VERSION=1.99
FROM docker.io/library/rust:${RUST_VERSION}-trixie

# C/C++ toolchain for the bundled SQLite, DuckDB and zstd is already in the
# image (gcc, g++, make). mingw-w64 is only for the experimental Windows
# cross build; cmake is not needed (DuckDB is built with the cc crate).
RUN apt-get update \
 && apt-get install -y --no-install-recommends mingw-w64 \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy llvm-tools-preview \
 && rustup target add x86_64-pc-windows-gnu

# Check tools, pinned and built from crates.io with their lock files.
ARG CARGO_DENY_VERSION=0.22.3
ARG CARGO_LLVM_COV_VERSION=0.9.4
RUN cargo install --locked cargo-deny --version ${CARGO_DENY_VERSION} \
 && cargo install --locked cargo-llvm-cov --version ${CARGO_LLVM_COV_VERSION} \
 && rm -rf /usr/local/cargo/registry

# Build output and downloaded crates live in named volumes (see _start.*):
# much faster than a bind mount from a Windows drive, and kept between runs.
ENV CARGO_TARGET_DIR=/cache/target \
    CARGO_HOME=/usr/local/cargo \
    CARGO_TERM_COLOR=always \
    RUST_BACKTRACE=1

WORKDIR /src
CMD ["bash", "/src/docker/ci.sh", "all"]
