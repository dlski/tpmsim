# Public client tests

Run from the simulator module directory. This package opens a device through the public API and sends TPM command frames. Tests needing access to internal state remain beside the handlers. From the checkout root, `make test-reference` compares selected cases with the Microsoft software TPM.

```sh
CGO_ENABLED=0 go test -count=1 ./conformance
CGO_ENABLED=0 go test -run '^TestPolicySecretActivateCredential$' -v ./conformance
CGO_ENABLED=0 go test -run '^$' -fuzz '^FuzzWireProtocol$' -fuzztime=10s ./conformance
```

[Enrollment](acceptance_test.go) covers client transport, certificates and credential activation. PCR group tests check password changes, startup and saved policy images. The policy tests change the command or its parameters and check that the original request still succeeds.

[Inspection](inspect_test.go) and [tracing](trace_test.go) check state at command boundaries. The [fuzz targets](fuzz_protocol_test.go) exercise framing, command sequences and event handling. To include code executed in this package in the coverage profile, use `go test -coverpkg=./... -coverprofile=coverage.out ./...` in the module or `make coverage` from the full repository.
