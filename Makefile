# Run each sibling module independently, even if a parent has a go.work.
export GOWORK := off

.PHONY: test test-core test-audit test-reference test-swtpm test-fwtpm coverage example check-commands update-commands

test: test-core test-audit check-commands

test-core:
	CGO_ENABLED=0 go -C tpmsim test -count=1 ./...

test-audit:
	CGO_ENABLED=0 go -C tpmaudit test -count=1 ./...

test-reference:
	CGO_ENABLED=1 go -C refsim test -count=1 ./...

test-swtpm:
	TPMSIM_SWTPM=1 CGO_ENABLED=1 go -C refsim test -count=1 ./...

test-fwtpm:
	@test -n "$$TPMSIM_FWTPM" || { echo "Set TPMSIM_FWTPM to the fwTPM server binary (see docs/conformance/fwtpm.md)" >&2; exit 1; }
	CGO_ENABLED=1 go -C refsim test -v -count=1 -run '^Test(FWTPM(Digest|Boundaries|ParameterEnd|Policy)?|CommandInventory)$$' .

# Include code reached through public-API tests in the conformance directory.
coverage:
	CGO_ENABLED=0 go -C tpmsim test -count=1 -coverpkg=./... -coverprofile=../coverage.out ./...
	go -C tpmsim tool cover -func=../coverage.out

example:
	CGO_ENABLED=0 go -C tpmsim run ../examples/observe.go
	CGO_ENABLED=0 go -C tpmsim run ../examples/mlkem/main.go
	CGO_ENABLED=0 go -C tpmsim run ../examples/mldsa/main.go

check-commands:
	CGO_ENABLED=0 go run tools/commands.go

update-commands:
	CGO_ENABLED=0 go run tools/commands.go -write

.PHONY: check-modules vet race test-consumer

check-modules:
	CGO_ENABLED=0 go test tools/release/main.go tools/release/main_test.go
	@set -e; for dir in tpmsim tpmaudit refsim; do \
		go -C $$dir mod tidy -diff; \
		go -C $$dir mod verify; \
	done

vet:
	CGO_ENABLED=0 go -C tpmsim vet ./...
	CGO_ENABLED=0 go -C tpmaudit vet ./...
	CGO_ENABLED=1 go -C refsim vet ./...

race:
	CGO_ENABLED=1 go -C tpmsim test -race -shuffle=on -count=1 ./...
	CGO_ENABLED=1 go -C tpmaudit test -race -shuffle=on -count=1 ./...

test-consumer:
	sh tools/test-consumer.sh

.PHONY: fuzz-smoke check-core-release check-viewer-release

fuzz-smoke:
	@set -e; for target in FuzzWireProtocol FuzzCommandLifecycle FuzzEventHandling; do \
		CGO_ENABLED=0 go -C tpmsim test ./conformance -run '^$$' -fuzz "^$$target$$" -fuzztime=3s -parallel=2; \
	done

check-core-release:
	CGO_ENABLED=0 go run tools/release/main.go tpmsim

check-viewer-release:
	CGO_ENABLED=0 go run tools/release/main.go tpmaudit
	CGO_ENABLED=0 go -C tpmaudit build -mod=readonly ./...
