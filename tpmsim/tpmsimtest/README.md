# TPM test scenarios

**For Go test authors who need a specific starting state.** Each row links to a runnable test. Try the measured boot case from the repository root.

```sh
go -C tpmsim test -count=1 -v -run '^TestMeasuredBoot$' ./tpmsimtest
```

Use `tpmsimtest.New(t)` for enrollment or `tpmsimtest.NewPlatform(t)` for persistence and advanced policies. Both close automatically. A PCR is a measurement register, an EK is the device’s endorsement key, and NV is nonvolatile storage.

| Start with | What to do | What to check |
|---|---|---|
| [Known boot measurements](scenarios_test.go#L22) | Feed raw events to `MeasureSHA256` in order. | `PCRRead` returns the expected PCR 7 value. |
| [Stale PCR policy](scenarios_test.go#L48) | On a platform device, run `PolicyPCR`, extend again, repeat the assertion. | `TPM_RC_PCR_CHANGED`. With tracing enabled, `Capture(2)` shows the extend and refusal. |
| [Loaded storage key](scenarios_test.go#L82) | Run `CreatePrimary` with `ECCSRKTemplate` after opening. | `ReadPublic` returns the same Name. Flush when done. |
| [Persistent storage key](scenarios_test.go#L149) | On a platform device, run `CreatePrimary` and `EvictControl`, then close and checkpoint. | `ReadPublic` returns the original Name at the persistent handle. `ReadClock` reports a safe clock. |
| [One transient failure](scenarios_test.go#L99) | Inject `FaultRetry` once for `PCRRead`. | The extend succeeds. Only the first read needs retrying. |
| [Two devices, one vendor](fixtures_test.go#L17) | Reuse the option from `NewVendor`. | Same trusted issuer, different EKs. |
| [Untrusted lookalike](fixtures_test.go#L17) | Create another issuer with the same vendor details. Trust only the first root. | Issuer validation fails. |
| [Right issuer, wrong key](scenarios_test.go#L117) | Select `KeyMismatch` from `EKFixtures()`. | The issuer signed the certificate for a different EK. |
| [Independent NV copies](fixtures_test.go#L82) | Define and write an index, checkpoint, then open two copies. | A write on one copy leaves the other unchanged. |

## Reuse a provisioned device

Provision once and take a checkpoint. Each copy starts with its own persistent state. Send boot events and start sessions on each copy.

Inside a Go test, import `crypto/x509`, `github.com/dlski/tpmsim/tpmsim` and its `tpmsimtest` subpackage.

```go
root, vendor := tpmsimtest.NewVendor(t, tpmsim.Vendor{Manufacturer: "TEST"})
roots := x509.NewCertPool()
roots.AddCert(root) // Give the verifier this pool.

source := tpmsimtest.NewPlatform(t, vendor)
// Provision persistent keys or NV data on source.Transport() here.
if err := source.Close(); err != nil {
    t.Fatal(err)
}
ready := tpmsimtest.Checkpoint(t, source)

device := tpmsimtest.NewPlatform(t, ready)
tr := device.Transport()
tpmsimtest.MeasureSHA256(t, tr, 7, []byte("firmware"), []byte("boot policy"))
// Pass tr to the application.
```

Reopen with the same profile. A checkpoint of a running device without a shutdown marker simulates power loss. A subsequent `ReadClock` reports `safe=false`. Checkpoints include private keys. Keep them inside the test environment.

**Already have event digests?** Use `tpm2.PCRExtend` directly. [MeasureSHA256](measure.go) hashes each raw event once and sends one extend per event. Running it twice on the same device extends twice.

**Already have a test CA?** Use `tpmsim.WithEKCA` and `tpmsim.WithVendor`. Pin the root independently. The generated issuer lacks revocation data for its intermediate. Supply your own chain and revocation data if your verifier checks every issuer.
