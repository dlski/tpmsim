# Public client tests

**For contributors checking what a Go client can observe.** These tests use the public API and send real TPM command frames. Put tests that need private state beside the corresponding handler.

Run from the repository root. The first command checks one credential activation. The second runs the full client suite. The third tries varied inputs for ten seconds.

```sh
CGO_ENABLED=0 go -C tpmsim test -run '^TestPolicySecretActivateCredential$' -v ./conformance
CGO_ENABLED=0 go -C tpmsim test -count=1 ./conformance
CGO_ENABLED=0 go -C tpmsim test -run '^$' -fuzz '^FuzzWireProtocol$' -fuzztime=10s ./conformance
```

[Enrollment](acceptance_test.go) covers client transport, certificates and credential activation. PCR group tests check password changes, startup and saved policy images. The policy tests change the command or its parameters and check that the original request still succeeds.

[Inspection](inspect_test.go) and [tracing](trace_test.go) check state at command boundaries. The [fuzz targets](fuzz_protocol_test.go) exercise framing, command sequences and event handling. Run `make coverage` to include all simulator code exercised by these client tests. For a comparison with Microsoft’s software TPM, run `make test-reference` with a C compiler installed.
