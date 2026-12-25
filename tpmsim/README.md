# tpmsim library

**For Go developers connecting an application to a simulated TPM.** The application uses the same `go-tpm` transport as it would with hardware. The test owns the device, chooses its settings and can inspect the resulting state.

## Open a device and see one command

Use `tpmsim.Open()` for enrollment. The example below enables the platform commands so the client can read the clock. `Trace(64)` keeps the last 64 commands. Import `github.com/dlski/tpmsim/tpmsim` and `github.com/google/go-tpm/tpm2`.

```go
func lastCommand() (string, error) {
    profile := tpmsim.DefaultProfile().WithPlatformCommands()
    device, err := tpmsim.NewBuilder().Profile(profile).Trace(64).Open()
    if err != nil {
        return "", err
    }
    defer device.Close()

    if _, err := (tpm2.ReadClock{}).Execute(device.Transport()); err != nil {
        return "", err
    }
    _, history, err := device.Capture(1)
    if err != nil {
        return "", err
    }
    return history.Records[0].CommandName, nil
}
```

This returns `TPM2_ReadClock`. `Capture(1)` reads public state and the last record together. For snapshots alone, use `Inspect()` and `device.Snapshot()`. Both forms of observation are off by default.

## Test fixtures

Use `tpmsimtest.New(t)` for enrollment or `tpmsimtest.NewPlatform(t)` for platform commands. Both close automatically. Import `github.com/dlski/tpmsim/tpmsim/tpmsimtest`.

| Need | How |
|---|---|
| Several devices with one trusted issuer | Call `NewVendor` once and reuse the returned option. |
| Copies of a provisioned device | Close it, call `Checkpoint`, then open each copy with the same profile and key families. |
| Measured boot | Call `MeasureSHA256` with raw events in order. For existing digests, send `tpm2.PCRExtend` directly. |

A checkpoint keeps persistent keys, certificates and nonvolatile (NV) data. Recreate transient keys, sessions and measurements after opening. A live checkpoint without a shutdown marker simulates power loss. The reopened device reports an unsafe clock.

With file storage (`WithStatePath`), an existing file takes priority over a checkpoint. Check the error from `Close()` to catch a failed save. Images can include private keys and the test issuer’s signing key. Keep them private.

## PCR authorization

A platform configuration register (PCR) belongs to one hash bank. A group shares its password and policy across the selected register numbers in all banks. The standard platform group covers PCRs 20–22. For a test that resets a register at locality zero, the simulator's normal access level, use this profile when opening the device.

```go
profile := tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)
```

The following code sets a password through PCR 16 and uses it to reset PCR 23. Import `github.com/dlski/tpmsim/tpmsim/policy` as well.

```go
func resetPCR(device *tpmsim.TPM) error {
    tr := device.Transport()
    if err := policy.SetPCRAuthValue(tr, 16, nil, []byte("test")); err != nil {
        return err
    }
    _, err := (tpm2.PCRReset{PCRHandle: tpm2.AuthHandle{
        Handle: 23, Auth: tpm2.PasswordAuth([]byte("test")),
    }}).Execute(tr)
    return err
}
```

A nil authorization uses the empty password. A fresh startup clears the group password. `policy.SetPCRAuthPolicy` uses platform authorization to set a persistent policy. While it is set, the group requires a matching policy session. Reopen with the same group.

## Optional features

Chain options on `NewBuilder()` before `Open()`. Each enables the platform profile. The client packages below live under `github.com/dlski/tpmsim/tpmsim/`.

| Option | Client package | What it adds |
|---|---|---|
| `WithPolicyExtensions()` | `policy` | `Capability` checks a property now. `Parameters` restricts a later command by its code and parameters. |
| `WithDigestCommands()` | `digest` | Sign or verify a digest with fixed-scheme RSA or ECDSA keys. Verification returns a ticket for policy approval. |
| `WithMLKEM()` | `mlkem768` | Exchange a shared secret. New devices get an ML-KEM endorsement certificate by default. |
| `WithMLDSA()` | `mldsa65` | Create attestation keys that sign TPM statements. Check the challenge and measurements as well as the signature. |

Run `go test -run '^Example' . ./policy` from this directory for working examples.

[Local setup](../README.md#use-from-another-module) · [Test scenarios](tpmsimtest/README.md) · [Client tests](conformance/README.md) · [Architecture](../docs/architecture/README.md) · [Command index](../docs/tcg/commands.md)
