#!/bin/sh
# Build the Hashwarden build-environment image (Debian 13 + Rust + check tools).
cd "$(dirname "$0")" && docker build -t hashwarden_build -f docker/Dockerfile docker
