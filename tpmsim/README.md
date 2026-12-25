# tpmsim library

This directory is the complete `github.com/dlski/tpmsim/tpmsim` Go module. It runs in process without cgo, a server or a physical TPM. Use synthetic data and trusted state images.

```sh
GOWORK=off CGO_ENABLED=0 go test ./...
GOWORK=off go test -run '^Example' .
```

Start with the [examples](example_test.go) for a PCR read and a command trace. [Open](lifecycle.go) selects the enrollment profile. [Builder](builder.go) adds platform commands, inspection and history. Tests can use [tpmsimtest.New](tpmsimtest/new.go) for automatic cleanup.

## Test fixtures

[Runnable scenarios](tpmsimtest/README.md) cover measured boot, PCR policy, a loaded key, retries, vendor trust and NV state. Use `tpmsimtest.NewVendor` for a fresh root and intermediate issuer. Reuse its option to manufacture several devices, or use `tpmsimtest.Checkpoint` to fork one provisioned device.

| Before opening | After opening |
|---|---|
| Restore the identity, certificates, persistent keys and NV contents. Supply the original profile, key families and desired clock. | Extend PCRs, load transient objects and start fresh sessions through `device.Transport()`. These commands appear in an enabled trace. |

A checkpoint follows [State](lifecycle.go) and [WithState](api.go). An existing `WithStatePath` file takes priority. Use `tpmsimtest.NewPlatform` for `EvictControl` and `ReadClock`. Close before capturing an orderly image. A running device captured without a shutdown marker starts up as after power loss with an unsafe clock. Images and checkpoints include private keys, including the test issuer's signer. Keep them within trusted tests.

## Optional ML-KEM-768

`tpmsim.NewBuilder().WithMLKEM().Open()` enables the platform commands, `TPM2_Encapsulate` and `TPM2_Decapsulate`. Manufacture adds an H-27 endorsement certificate by default. Reopen saved images with the same option. The [mlkem768 package](mlkem768/public.go) provides the templates and wire types for go-tpm. Use `mlkem768.Parse` to read the public area and [the command helpers](mlkem768/commands.go) for the two exchanges. Keep the returned shared secret private.

## Optional ML-DSA-65

`tpmsim.NewBuilder().WithMLDSA().Open()` enables restricted ML-DSA-65 attestation keys. Add `WithMLKEM()` for H-27 activation. [Create a template](mldsa65/public.go) with `mldsa65.Template().TPM2B()`, then use [mldsa65.Quote](mldsa65/attest.go) and `Public.Verify`. Verify the challenge and PCR claims separately. Reopen v7 images with the same family selection. See [the full guide](../docs/architecture/mldsa.md) for scope and examples.

Use `mldsa65.NVCertify` with separate signer and read authorizations. See the [response size and retry examples](../docs/conformance/mldsa-diagnostics.md).

## Optional v185 digest commands

`tpmsim.NewBuilder().WithDigestCommands().Open()` adds SignDigest and VerifyDigestSignature for fixed-scheme RSASSA, RSAPSS and ECDSA. The [digest package](digest/digest.go) sends these commands and submits a verified ticket to PolicyAuthorize. [Walk through one approval](../docs/architecture/digest.md).

## Follow one command

1. [Transport](transport.go) locks the device. [Dispatch](dispatch.go) validates the frame and looks up the command in the [Part 3 registry](registry.go).
2. [Request parsing](request.go) retains the original parameter bytes. [Authorization](authorization.go) resolves the handles and verifies the caller before [session protection](session_protection.go) exposes plaintext.
3. A handler such as [NV_Write](nv.go) checks the selected resource and applies the change. [Response handling](response.go) commits session response data.
4. [Trace](trace.go) completes the record before the lock is released. [Capture](inspect.go) copies public state and recent records together for a reader.

[Device](device.go) groups state by lifetime. [Manufacture](manufacture.go) creates the initial identity. [Startup](startup.go) controls reset boundaries. The [state image](state_image.go) selects persistent fields. [File replacement](state_file.go) owns writing the host file.

The [conformance suite](conformance/README.md) exercises the API from a client. Tests beside the handlers can also inspect private state. In the full checkout, see `docs/architecture/README.md` for the design and `docs/tcg/commands.md` for the command-by-command index.
