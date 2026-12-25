# tpmsim

**For Go developers testing a TPM 2.0 client.** Run a Trusted Platform Module (TPM) inside your test process. Your client sends its usual commands. Your test can inspect keys, measurements and sessions after each command.

The simulator runs without hardware, a server or cgo. Use test credentials only. A saved device image contains private keys.

## Try it in a minute

From the checkout root with Go 1.27 or newer, run one example.

```sh
go -C tpmsim run ../examples/observe.go
```

The client creates a key, then unloads it. The two snapshots show the effect of each command.

```text
1  TPM2_CreatePrimary    loaded objects = 1
2  TPM2_FlushContext     loaded objects = 0
```

To watch a boot measurement and a signed report in the browser, run `go -C tpmaudit run ./examples/live`. Select **Quote** to inspect the report. Stop the viewer with Ctrl-C.

## Pick the device

| In a Go test | Use it for |
|---|---|
| `tpmsimtest.New(t)` | Enrollment, key creation, basic measurements and attestation |
| `tpmsimtest.NewPlatform(t)` | Persistent keys, protected sessions and advanced policies |

Both helpers close the device when the test ends. Give your client `device.Transport()`. For explicit control over startup, persistence or tracing, use `tpmsim.NewBuilder()`.

## Use from another module

Place your Go module beside this checkout. Run this command in the directory containing your `go.mod`. The second `tpmsim` in the path is the library directory.

```sh
go mod edit -require=github.com/dlski/tpmsim/tpmsim@v0.0.0 -replace=github.com/dlski/tpmsim/tpmsim=../tpmsim/tpmsim
```

### Read a PCR

A platform configuration register (PCR) accumulates measurements in order. Each hash algorithm has its own set of registers, called a bank. This test records one event and reads register 7 in the SHA-256 bank.

Save as `boot_test.go` in your module. Match the package name to your tests.

```go
package boot_test

import (
    "testing"

    "github.com/dlski/tpmsim/tpmsim/tpmsimtest"
    "github.com/google/go-tpm/tpm2"
)

func TestBoot(t *testing.T) {
    tr := tpmsimtest.New(t).Transport()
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

Run `go mod tidy` and `go test -v -run '^TestBoot$' .`. The bit `1 << 7` selects PCR 7. The test prints its 32-byte value. Change `"boot policy"` and run it again to see the measurement change.

## Where to go next

| If you want to… | Start here |
|---|---|
| Integrate the library or prepare a test device | [Library setup](tpmsim/README.md) · [Test recipes](tpmsim/tpmsimtest/README.md) · [Handling test keys](SECURITY.md) |
| Investigate a failed command | [Audit view](tpmaudit/README.md) · [Known differences](docs/conformance/README.md#differences-by-command) |
| Check whether a workflow is supported | [Command directory](docs/tcg/commands.md) · [Missing commands](docs/conformance/command-inventory.md) · [Tested behavior](docs/conformance/parity.md) |
| Change or review the simulator | [Architecture](docs/architecture/README.md) · [Contributing](CONTRIBUTING.md) · [Reference tests](refsim/README.md) |

[Apache 2.0 license](LICENSE)
