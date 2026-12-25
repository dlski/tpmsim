# tpmsim library

This Go module runs a TPM 2.0 in process. Give your client `device.Transport()`. The transport accepts TPM command bytes and returns TPM responses. The code below uses the package `github.com/dlski/tpmsim/tpmsim`.

```go
profile := tpmsim.DefaultProfile().WithPlatformCommands()
device, err := tpmsim.NewBuilder().Profile(profile).Trace(64).Open()
if err != nil {
    return err
}
defer device.Close()
tr := device.Transport()
```

`tpmsim.Open()` gives you the smaller enrollment device. For file-backed persistence, check the error from `Close`. Use `Inspect()` for public snapshots or `Trace(n)` to retain the last n commands as well.

## Test fixtures

- `tpmsimtest.New(t)` and `NewPlatform(t)` close each device at cleanup.
- `NewVendor` makes a root certificate and an option for issuing device certificates. Reuse the option for several devices with one trusted root.
- `Checkpoint` saves persistent keys, certificates and nonvolatile (NV) data. Close first for an orderly boot. A running checkpoint without a shutdown marker reopens with an unsafe clock. An existing `WithStatePath` file takes priority.
- Reopen with the same profile and key families. Use ordinary commands to load transient keys, start sessions and measure boot events. `MeasureSHA256` accepts raw events in order. Pass existing digests directly to `PCRExtend`.

Keep images and checkpoints private. They include secret keys and can include a test issuer's signing key.

## PCR authorization

`tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)` gives registers 16 and 23 one shared password and policy. Pass this profile to `Profile` above. The standard platform group covers 20–22. Choose 23 to test reset at the normal application locality.

```go
err = policy.SetPCRAuthValue(tr, 16, nil, []byte("test"))
if err != nil {
    return err
}
_, err = (tpm2.PCRReset{PCRHandle: tpm2.AuthHandle{
    Handle: 23, Auth: tpm2.PasswordAuth([]byte("test")),
}}).Execute(tr)
```

Import `github.com/dlski/tpmsim/tpmsim/policy` and `github.com/google/go-tpm/tpm2` for this example. A nil authorization uses the empty password. The group password clears on a fresh startup. `policy.SetPCRAuthPolicy` sets a persistent policy using platform authorization. While it is set, the group requires a matching policy session. Reopen with the same group.

## Optional features

Chain options on `NewBuilder()` before `Open()`. Each enables the platform commands.

| Option | Client package | What it adds |
|---|---|---|
| `WithPolicyExtensions()` | `policy` | `Capability` checks a property now. `Parameters` restricts a later command to a specified command code and parameter hash. |
| `WithDigestCommands()` | `digest` | Sign or verify a digest with fixed-scheme RSA or ECDSA keys. Verification returns a ticket for policy approval. |
| `WithMLKEM()` | `mlkem768` | Encapsulate and decapsulate a shared secret. New devices get an H-27 endorsement certificate by default. |
| `WithMLDSA()` | `mldsa65` | Create restricted attestation keys. After checking a quote signature, verify the challenge and PCR claims separately. |

## Follow one command

The transport locks the device. Dispatch checks the frame and looks up the command. Authorization checks the caller before decryption. The handler checks its inputs and changes state. Response handling finishes the sessions. Tracing records the result before the lock is released. `Capture(n)` copies public state and recent records together.

Run `CGO_ENABLED=0 go test ./...` here. `go test -run '^Example' . ./policy` runs the usage examples.

[Test scenarios](tpmsimtest/README.md) · [Client tests](conformance/README.md) · [Architecture](../docs/architecture/README.md) · [Command index](../docs/tcg/commands.md)
