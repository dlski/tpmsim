# tpmsim

Run a TPM 2.0 inside a Go test. Pass `device.Transport()` to an ordinary go-tpm client. Each device owns its keys, registers and sessions. The simulator needs Go 1.27 or newer, runs without cgo and opens no sockets.

## Try it in a minute

Run from the checkout root.

```sh
make example
go -C tpmaudit run ./examples/live
```

The first command creates and flushes a key, then verifies post-quantum enrollment and attestation examples. The second opens a browser, measures a boot event, activates a credential and signs a report about the measurement. Select **Quote** to inspect the result. Stop the viewer with Ctrl-C.

## Read a PCR

A platform configuration register (PCR) records measurements in order. This test extends register 7 and reads it back from the SHA-256 bank.

```go
package boot_test

import (
    "testing"

    "github.com/dlski/tpmsim/tpmsim/tpmsimtest"
    "github.com/google/go-tpm/tpm2"
)

func TestBoot(t *testing.T) {
    tr := tpmsimtest.New(t).Transport() // Cleanup is automatic.
    tpmsimtest.MeasureSHA256(t, tr, 7, []byte("boot policy"))
    result, err := (tpm2.PCRRead{
        PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
            {Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1 << 7, 0, 0}},
        }},
    }).Execute(tr)
    if err != nil {
        t.Fatal(err)
    }
    t.Logf("PCR 7 = %x", result.PCRValues.Digests[0].Buffer)
}
```

## Pick the device

| Need | Use |
|---|---|
| Enrollment and attestation | `tpmsim.Open()` or `tpmsimtest.New(t)`. The 24 commands cover RSA and ECC keys, synthetic certificates and basic measurements. |
| Persistent keys, policies or protected sessions | `tpmsimtest.NewPlatform(t)` opens the 98-command profile. |
| Optional features | Chain `WithPolicyExtensions()`, `WithDigestCommands()`, `WithMLKEM()` or `WithMLDSA()` on `tpmsim.NewBuilder()` before `Open()`. Each enables the platform profile. |
| Reusable fixtures | `tpmsimtest.NewVendor` creates a test issuer. `tpmsimtest.Checkpoint` copies a provisioned device. |
| Command history | `tpmsim.NewBuilder().Trace(64).Open()` keeps the last 64 records. `device.Capture(8)` returns public state and up to eight records together. |

## Public API boundaries

The caller that opens a device owns persistence and checks `Close()` errors. Give clients the transport and read-only tools the inspection interface. Use synthetic data. Anyone with the state image can recover private keys and restore old state.

## Use from another module

Place this checkout beside the consumer directory and use Go 1.27 or newer in the consumer. Add the test above to the consumer, then run these commands there. The second `tpmsim` in the path is the module directory.

```sh
go mod edit -require=github.com/dlski/tpmsim/tpmsim@v0.0.0 -replace=github.com/dlski/tpmsim/tpmsim=../tpmsim/tpmsim
go mod tidy
go test -v ./...
```

For an embedded viewer, import `github.com/dlski/tpmsim/tpmaudit` and add the same local mapping for that module before `go mod tidy`. The main module supplies both replacements.

## Check the checkout

`make test` checks the simulator, viewer and command tables. `make test-consumer` runs a separate Go client. The optional reference suite needs a C compiler.

[Library](tpmsim/README.md) · [Test recipes](tpmsim/tpmsimtest/README.md) · [Viewer](tpmaudit/README.md) · [Reference tests](refsim/README.md)

[Architecture](docs/architecture/README.md) · [Command directory](docs/tcg/commands.md) · [Coverage](docs/conformance/command-inventory.md) · [Behavior](docs/conformance/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
