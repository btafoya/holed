#!/bin/sh
# Run the test suite in a bare ubuntu:24.04 container using the host's Go
# toolchain and module cache (no network needed). Extra args go to `go test`.
# Live DNSSEC checks: HOLED_LIVE=1 ./packaging/test-docker.sh -run Live ./internal/resolver
set -e
cd "$(dirname "$0")/.."
exec docker run --rm --network=host \
  -v "$(go env GOROOT)":/goroot:ro -v "$(go env GOMODCACHE)":/modcache -v "$PWD":/src -w /src \
  -e PATH=/goroot/bin:/usr/bin:/bin -e GOROOT=/goroot -e GOMODCACHE=/modcache -e GOPROXY=off \
  -e GOTOOLCHAIN=local -e GOFLAGS=-buildvcs=false -e GOCACHE=/tmp/gocache -e HOLED_LIVE \
  ubuntu:24.04 go test "${@:-./...}"
