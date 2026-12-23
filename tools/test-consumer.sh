#!/bin/sh
# With two versions, test published modules without local replacements.
set -eu
export GOWORK=off CGO_ENABLED=0
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
core=github.com/dlski/tpmsim/tpmsim
viewer=github.com/dlski/tpmsim/tpmaudit
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$root/tools/testdata/consumer_test.go" "$tmp/"
# Keep the helper's external test package in its own directory.
mkdir "$tmp/helper"
cp "$root/tpmsim/tpmsimtest/new_test.go" "$tmp/helper/"
cd "$tmp"
printf 'module example.com/consumer\n\ngo 1.27\n' > go.mod
case $# in
    0)
        go mod edit -require="$core@v0.0.0" -replace="$core=$root/tpmsim" \
            -require="$viewer@v0.0.0" -replace="$viewer=$root/tpmaudit"
        ;;
    2)
        go mod edit -require="$core@$1" -require="$viewer@$2"
        ;;
    *) echo 'usage: sh tools/test-consumer.sh [core-version viewer-version]' >&2; exit 2 ;;
esac
go mod tidy
go test -mod=readonly -count=1 ./...
if [ "$#" = 2 ]; then
    test "$(go list -m -f '{{.Version}}' "$core")" = "$1"
    test "$(go list -m -f '{{.Version}}' "$viewer")" = "$2"
    GOBIN="$tmp" go install "$viewer/cmd/tpmaudit@$2"
else
    go build -mod=readonly -o "$tmp/tpmaudit" "$viewer/cmd/tpmaudit"
fi
