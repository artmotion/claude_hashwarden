#!/usr/bin/env bash
# Run the CI checks in the build container. Arguments: stages (default: all).
cd "$(dirname "$0")" || exit 1
docker run --rm -it \
  -v "$PWD":/src \
  -v hashwarden_target:/cache/target \
  -v hashwarden_cargo_registry:/usr/local/cargo/registry \
  -v hashwarden_cargo_git:/usr/local/cargo/git \
  hashwarden_build bash /src/docker/ci.sh "${@:-all}"
