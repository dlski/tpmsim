# tpmsim

Run a TPM 2.0 inside a Go test. Give an ordinary go-tpm client a transport, send real command frames, and inspect how a key, policy session or PCR changed. Each device owns its state. It opens no sockets and needs no hardware or emulator process.

**Go 1.27 or newer · Apache-2.0**. Start with a checkout and `make example`. For use before the first release, follow [local integration](#use-from-another-module).

[TCG architecture baseline](docs/architecture/README.md#tcg) · [Command directory](docs/tcg/commands.md) · [Missing commands by peer](docs/conformance/command-inventory.md) · [Parity evidence](docs/conformance/parity.md) · [Behavioral scope](docs/conformance/README.md)

## Repository map

| Module | What to import or run | Dependencies |
|---|---|---|
| [tpmsim](tpmsim/go.mod) | `github.com/dlski/tpmsim/tpmsim`, [inspect](tpmsim/inspect/inspect.go), [tpmsimtest](tpmsim/tpmsimtest/new.go) | Pure Go. The engine has no dependency on either companion module. |
| [tpmaudit](tpmaudit/README.md) | `github.com/dlski/tpmsim/tpmaudit` and its loopback demo | The HTTP handler imports the inspection types and Go standard library. The demo also opens a simulator. |
| [refsim](refsim/README.md) | `github.com/dlski/tpmsim/refsim` (test suite) | Uses cgo for the Microsoft test engine. Only this test module requires it. |

The repository root coordinates these three modules. Go imports include the module directory, so the second `tpmsim` in the library path is intentional. [The simulator](tpmsim/README.md) can be copied and built on its own. Its [conformance tests](tpmsim/conformance/README.md) act as Go clients and need no physical TPM. An application adapter belongs in its consumer's repository.

## Try it in a minute

From the repository root, run `make example`. The [first example](examples/observe.go) loads a storage key, captures the command and object count together, then flushes the key and captures again.

```text
1  TPM2_CreatePrimary    loaded objects = 1
2  TPM2_FlushContext     loaded objects = 0
ML-KEM-768   protected round trip verified
H-27         NV certificate verified and ECC attestation key activated
ML-DSA-65    H-27 activation and fresh PCR 7 quote verified
```

To follow a longer sequence, run the viewer from this checkout.

```sh
(cd tpmaudit && GOWORK=off CGO_ENABLED=0 go run ./cmd/tpmaudit -demo platform)
```

Open the printed loopback address. Select a key or session to follow its lifetime through the command history. Stop with Ctrl-C. The demo uses its own in-process device, so the browser cannot control a hardware TPM.

## Read a PCR

```go
package main

import (
    "fmt"
    "log"

    "github.com/dlski/tpmsim/tpmsim"
    "github.com/google/go-tpm/tpm2"
)

func main() {
    device, err := tpmsim.Open()
    if err != nil {
        log.Fatal(err)
    }
    defer device.Close()

    result, err := (tpm2.PCRRead{
        PCRSelectionIn: tpm2.TPMLPCRSelection{
            PCRSelections: []tpm2.TPMSPCRSelection{
                {Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1, 0, 0}},
            },
        },
    }).Execute(device.Transport())
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("PCR 0 = %x\n", result.PCRValues.Digests[0].Buffer)
}
```

The selection has one bit set for PCR 0. The TPM returns its 32-byte value in the SHA-256 bank. The [executable examples](tpmsim/example_test.go) also show how to read a command trace. In a Go test, `tpmsimtest.New(t)` from [tpmsimtest](tpmsim/tpmsimtest/new.go) opens the default device and registers cleanup.

Use the [test scenario catalog](tpmsim/tpmsimtest/README.md) to start with a measured boot, a loaded key, a policy session or a provisioned test device.

## Pick the device

| Need | Entry point |
|---|---|
| Enrollment and attestation | `tpmsim.Open()` starts the 24-command profile with RSA-2048 and P-256 endorsement keys and synthetic certificates. |
| Measured boot, protected sessions, persistent objects, typed NV and more | `tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Open()` exposes 96 commands. |
| [ML-KEM-768](docs/architecture/mlkem.md) and an H-27 endorsement certificate | `tpmsim.NewBuilder().WithMLKEM().Open()` adds encapsulation and decapsulation to the platform commands. Run the [example](examples/mlkem/main.go) with `go -C tpmsim run ../examples/mlkem/main.go`. |
| [ML-DSA-65 attestation](docs/architecture/mldsa.md) | `tpmsim.NewBuilder().WithMLDSA().Open()` enables restricted signing keys. Combine with `WithMLKEM()` for the [enrollment example](examples/mldsa/main.go). |
| [v185 digest signing and verification](docs/architecture/digest.md) | `tpmsim.NewBuilder().WithDigestCommands().Open()` adds two commands for fixed-scheme RSA and ECDSA. The [peer comparisons](docs/conformance/fwtpm.md) cover digest tickets and PQC enrollment. |
| Reproduce an identity | `WithSeed` and `WithClock` control test inputs. Some signatures, session values and opaque buffers still vary. |
| Persist a test device | Save `State()` for `WithState`, or select `WithStatePath` and check the error from `Close`. Treat images as secrets. |
| Observe decisions | Select `Inspect()` or `Trace(64)` on the builder. `Capture(8)` returns a public snapshot and up to eight recent records at one command boundary. |
| Exercise recovery | `Inject` returns a function that removes the rule. Use `Events` to check whether the intended rule fired. |

The full [command directory](docs/tcg/commands.md) lists the profiles, handle positions and Go handlers in TCG Part 3 order. [How it works](docs/architecture/README.md) follows a protected write and a device restart. [Behavioral limits](docs/conformance/README.md) cover interoperability and differences.

## Public API boundaries

Keep the device owner responsible for opening, persistence and closing. Give a TPM client the transport, and give a viewer only the [inspection interface](tpmsim/inspect/inspect.go). Keep the test helpers in test code. The optional reference module is for comparisons.

Check the error from Open. An unknown or repeated EK algorithm, a nil option or an invalid vendor identifier for a new device fails during setup. A restored image supplies its own identity. [Fault injection](tpmsim/conformance/options_contract_test.go) is a test control. An unknown fault kind or negative timing duration panics. Wire refusals are returned to the caller as TPM responses.

## Use from another module

The library and viewer have separate [version tags](CONTRIBUTING.md#releasing-the-modules). Once tagged, use `go get github.com/dlski/tpmsim/tpmsim@latest` and optionally `go get github.com/dlski/tpmsim/tpmaudit@latest`.

For local development, place this checkout beside the consumer. In the consumer's module directory run the following, then import `github.com/dlski/tpmsim/tpmsim` and use `go mod tidy` after adding the import.

```sh
go mod edit -require=github.com/dlski/tpmsim/tpmsim@v0.0.0
go mod edit -replace=github.com/dlski/tpmsim/tpmsim=../tpmsim/tpmsim
```

To embed the viewer from a local checkout, also add its module to the consumer before running `go mod tidy`. Go uses the main module's replacements.

```sh
go mod edit -require=github.com/dlski/tpmsim/tpmaudit@v0.0.0
go mod edit -replace=github.com/dlski/tpmsim/tpmaudit=../tpmsim/tpmaudit
```

The simulator library has no local replacements. Its only direct dependency is [go-tpm](https://github.com/google/go-tpm), used for wire types and transport compatibility.

## Check the checkout

Run these targets from the repository root. The [Makefile](Makefile) shows the equivalent Go commands.

| Target | Scope |
|---|---|
| `make test` | Simulator, public conformance tests, viewer and the [command and evidence checks](tools/commands.go), all with cgo disabled. |
| `make test-consumer` | Build a separate Go project using both local modules, check a command trace and the embedded viewer, and compile the CLI. |
| `make check-modules` | Check tidy state and dependency integrity in all three modules. |
| `make vet` and `make race` | Vet all modules and run the simulator and viewer with race detection. Requires a C toolchain. |
| `make test-reference` | Optional tests against the Microsoft software TPM. Requires a C toolchain. |
| `make test-swtpm` | Run the reference suite with additional swtpm comparisons. See [requirements](refsim/README.md). |
| `make coverage` | Combined simulator and client-test coverage. Writes `coverage.out`. |
| `make update-commands` | Refresh the command table and test links. Preserves reviewed decisions and scope. |

To test the library alone, run `GOWORK=off CGO_ENABLED=0 go -C tpmsim test ./...`. See [contributing](CONTRIBUTING.md) and [security boundaries](SECURITY.md) before extending it. A process holding the simulator can recover its keys, alter its clock or restore an earlier image.
