# ML-DSA-65 streaming experiment

**P6 stays disabled.** The signing experiment resumed after discarding its running hash. The verifier still needs the original message. A device accepting arbitrary SequenceUpdate input would have to retain that input somewhere to verify at completion. This fails the [bounded-state requirement](../architecture/pqc-next.md). Existing [restricted attestation](../architecture/mldsa.md) signs a bounded TPM-generated statement and remains independent of this decision.

## Reproduce

From the repository root, run the [provider test and benchmark](../../tpmsim/mldsa65/streaming_test.go).

```sh
cd tpmsim
export GOWORK=off CGO_ENABLED=0 GOFIPS140=off
for version in go1.27.0 go1.27.5; do
  GOTOOLCHAIN="$version" go doc -all crypto/mldsa
  GOTOOLCHAIN="$version" go test ./mldsa65 -count=1 -v \
    -run '^TestMLDSAStreamingBoundary$' \
    -bench '^BenchmarkMLDSAStreamingSign$' -benchtime=3x
done
```

The [Go standard library](https://pkg.go.dev/crypto/mldsa) uses the [BSD-3-Clause license](https://go.dev/LICENSE). The experiment needs no new module or native library. It uses the simulator's Go 1.27 module.

## What passed

The test feeds the [RFC 9881 message representative](https://www.rfc-editor.org/rfc/rfc9881.html#externalmu) to the public signer. It saves the SHAKE256 state halfway through the input and restores it into a fresh instance. This is a local provider test. It adds no TPM option for callers to supply the representative.

- For 0, 1, 1,024 and 1,025 bytes, the original message verified after signing the resumed representative. Contexts were empty, 12 bytes including a NUL and the maximum 255 bytes. Changing the context, last byte of a nonempty message or signature failed verification.
- Signing a truncated 63-byte representative failed. Retrying with the intact 64 bytes succeeded. This exercises argument rejection only. Go exposes no documented distinct retry-limit result to map to TPM_RC_NO_RESULT under Library errata §2.4.
- The signing benchmark generated chunks up to 1,024 bytes each. A local darwin/arm64 run gave the following observations on both Go versions. Allocation totals can vary across runs.

| Input | Serialized SHAKE state | Allocated per signing operation |
|---|---:|---:|
| 1 KiB | 207 bytes | 6,416 bytes |
| 64 MiB | 207 bytes | 6,421 bytes |

The figures cover signing and a same-version hash restore. They do not measure peak live memory or the full authenticated TPM context.

## Where verification stops

`PrivateKey.Sign` accepts `crypto.MLDSAMu`. The public `mldsa.Verify` takes the message and `*mldsa.Options`, whose only field is the context. The same signature that verified over the original message failed when the verifier received the 64-byte representative as its message. See [Go issue 80272](https://github.com/golang/go/issues/80272).

[CIRCL ML-DSA-65](https://pkg.go.dev/github.com/cloudflare/circl/sign/mldsa/mldsa65) also takes the message as a byte slice. [MetaCubeX](https://github.com/MetaCubeX/mldsa) exports a backport of Go's private ML-DSA implementation. Adopting that fork would tie this path to a separate copy of the internals. Neither was added to the simulator.

Reopen P6 when a maintained pure-Go provider supports resumable verification or verification of a locally computed representative. Remaining checks include independent two-way interoperability, 64 MiB verification, retry from unchanged sequence state, live memory after warm-up, cross-toolchain restore and the complete 4,086-byte authenticated context limit. No signature sequence commands are advertised.
