# PQC after P4

**P5 and P7 are implemented. P6 remains disabled.** The independent enrollment workflow runs on a second software TPM. The [provider experiment](../conformance/streaming.md) found that verification still needs the entire message. The plan requires both signing and verification to resume from bounded state.

| Step | Result | Reproduce and inspect |
|---|---|---|
| P5A | Protected quotes, PCR change, two-way ML-KEM, activation and both NV certification forms passed. Refusal selectors, limits and certificate provisioning differ. | [Pinned wolfTPM build and observations](../conformance/fwtpm.md) |
| P5B | Signing resumed with a 207-byte serialized hash state. No supported bounded verifier passed the gate. | [Go 1.27.0 and 1.27.5](../conformance/streaming.md) |
| P5C | Both consumer transports passed. With a 32-byte challenge, 600 password-authorized bytes or 552 protected bytes filled the response. Both digest retries verified. | [Client, measurement and viewer tests](../conformance/mldsa-diagnostics.md) |
| P6 | No new sequence commands, provider dependency or context format. | [Conditions to reopen](../conformance/streaming.md) |
| P7 | Optional fixed-scheme RSA and ECDSA digest commands, verified tickets and policy authorization. | [Client and peer results](digest.md) |
| P8 | HashML-DSA and external μ are deferred separately. | See below. |

The [implementation history](pqc-review.md#implementation-status) and [original design](pqc-plan.md) explain the scope. The 24-command enrollment and 96-command platform configurations remain available. The [viewer inventory](../../tpmaudit/command_names_test.go) checks the option combinations through the 100-command device.

## P6 · Signature sequences, after P5B passes

Follow Library Part 1 §§29.4.5–29.4.6 and 46, Part 3 §§17.5–17.7, 20.3 and 20.6, and errata §§2.2–2.4. Use the current transient slots and [sequence owner](../../tpmsim/sequences.go). Introduce an explicit sequence kind with a signature-specific state value. Preserve hash, HMAC and event semantics. Keep the binding to the key's public identity, scheme, signing context and running provider state on the sequence. A reusable handle alone is insufficient.

| Command | Handler responsibility | Required observation |
|---|---|---|
| SignSequenceStart · 0x1AA | Check the key, fixed scheme, context and x509sign. Set sequence authorization. Defer signing-key authorization. | An invalid request consumes no slot. |
| VerifySequenceStart · 0x1A9 | Accept a compatible public-only key. Check context and the empty ML-DSA hint. | The verification sequence is distinct from a signing sequence. |
| SequenceUpdate · existing | Authorize the sequence and route the chunk by kind. | No full transcript is retained. The restricted-signing prefix check survives split input and save/load. |
| VerifySequenceComplete · 0x1A3 | Authorize the sequence, check the key binding and verify the supplied signature. The message arrives through updates. | Check TPM_ST_MESSAGE_VERIFIED and the NULL-hierarchy ticket. A changed key returns TPM_RC_SIGN_CONTEXT_KEY. |
| SignSequenceComplete · 0x1A4 | Authorize the sequence and key, validate the final buffer, check response capacity and finish signing. | Zero prior updates can succeed. Enforce the restricted-key TPM_GENERATED_VALUE rule across chunk boundaries. |

Test explicit flush, slot reuse, context restore, wrong key, wrong authorization, invalid signature and oversized output. Successful completion flushes the sequence. Pin each failure's session, audit, dictionary-attack and slot effects separately. Keep [context serialization](../../tpmsim/context_sequence.go), [resource admission](../../tpmsim/resources.go) and [response capacity](../../tpmsim/response.go) with their existing owners. Add unrestricted signing keys only with a tested use case. Decide the sequence capability at Open and publish the four commands together once both directions pass.

## P8 · Separate decisions

**P8a — HashML-DSA.** Require a concrete client, a maintained pure-Go implementation of the distinct prehash scheme, independent vectors and matching signature encoding. Check the prehash identifier and context. Include a negative control against pure ML-DSA applied to digest bytes. Leave the selector disabled until those checks pass.

**P8b — external μ.** Keep off by default. [PTP errata §3.2](https://cdn.trustedcomputinggroup.org/production/TCG_Errata_v1_1_for_PTP_1_07_pub_f1aca71996.pdf) makes this optional. Reconsider only with a caller requirement, P7 and supported independent verification. Require the device capability and key permission together. Preserve TPM_RC_EXT_MU when unavailable. Restricted pure ML-DSA keys cannot use SignDigest. Follow Library errata §2.5 for the NULL verified ticket and test that it grants no policy authority.

## Reopening P6

Read AGENTS.md and reproduce the [provider experiment](../conformance/streaming.md). Require a maintained public pure-Go API, bounded incremental verification and signing, independent two-way verification, an authenticated save/load cycle within 4,086 bytes and retry after failure. Measure live memory for generated 64 MiB inputs and check cross-toolchain restoration. Keep the sequence commands disabled until all criteria hold. No private Go internals, custom cryptographic implementation, message spool or unbounded buffer.

Follow the [command guide](../tcg/working-guide.md) for registry, tests, viewer references and evidence. Run the [repository checks](../../CONTRIBUTING.md#checks) and the [pinned peer comparison](../conformance/fwtpm.md) separately.
