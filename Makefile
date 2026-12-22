# Run each sibling module independently, even if a parent has a go.work.
export GOWORK := off

.PHONY: test test-core test-audit test-reference test-swtpm coverage example check-commands update-commands

test: test-core test-audit check-commands

test-core:
	CGO_ENABLED=0 go -C tpmsim test -count=1 ./...

test-audit:
	CGO_ENABLED=0 go -C tpmaudit test -count=1 ./...

test-reference:
	CGO_ENABLED=1 go -C refsim test -count=1 ./...

test-swtpm:
	TPMSIM_SWTPM=1 CGO_ENABLED=1 go -C refsim test -count=1 ./...

# Include code reached through public-API tests in the conformance directory.
coverage:
	CGO_ENABLED=0 go -C tpmsim test -count=1 -coverpkg=./... -coverprofile=../coverage.out ./...
	go -C tpmsim tool cover -func=../coverage.out

example:
	CGO_ENABLED=0 go -C tpmsim run ../examples/observe.go

check-commands:
	CGO_ENABLED=0 go run tools/commands.go

update-commands:
	CGO_ENABLED=0 go run tools/commands.go -write
