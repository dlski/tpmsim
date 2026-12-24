# After P7 · Tickets, command boundaries and peer compatibility

**Design record · 24 December 2026.** The table summarizes the implemented decisions after review. The sections that follow preserve the original observations and proposed work. Their tpmsim results describe the earlier behavior.

| Topic | Current state |
|---|---|
| Hash input limit and ticket hierarchy | Implemented. [Outcomes and peers](../conformance/README.md#ticket-issuers) |
| NULL digest ticket | The device emits the short form. The client and PolicyAuthorize read both. [Ticket forms](digest.md#reading-a-ticket) |
| Ticket ownership | [One file](../../tpmsim/tickets.go) owns the hash-check, creation and verification MACs and the proof lookup. Policy tickets stay with [their commands](../../tpmsim/policy_signed.go) and use the same lookup. The NULL hierarchy has its own [reset-scoped proof](../../tpmsim/tickets_test.go). |
| First partial NV write | Zero fill retained. [Recorded difference](../conformance/README.md#first-partial-nv-write) |
| ML-DSA NV certification | Size checked before signing. [Diagnostics](../conformance/mldsa-diagnostics.md) |
| Permanent peer coverage | [Hash limits, ticket issuers and the partial write](../../refsim/hash_limits_test.go), [trailing parameters](../../refsim/parameter_end_test.go), [signing and attestation bounds](../../refsim/signing_bounds_test.go) |

## What should be easy to understand?

A reader following the [TCG command directory](../tcg/commands.md) should be able to answer three questions without reconstructing the device. Which inputs can this operation refuse? Who owns the evidence it produces or accepts? What survives a refusal, a restart or a reset?

Keep the current dispatcher, per-device builder, [state lifetimes](ownership.md) and detached observer. The proposed changes stay inside the existing modules. Use two representative flows to judge the design.

```text
Hash or SequenceComplete                  VerifySignature or VerifyDigestSignature
    │ digest + hash-check ticket              │ verified ticket + key Name
    ▼                                         ▼
Sign or SignDigest                        PolicyAuthorize
    │ fixed or selected scheme                │ approved policy + reference
    ▼                                         ▼
Externally verifiable signature           Updated policy digest on success
```

These flows have different ticket types and different refusal rules. Keep the command's decisions visible in its handler. Share the rules that would change together under a specification revision.

## Evidence that changes the plan

### Hash needed a correctness fix

The probe read `TPM_PT_INPUT_BUFFER` on each software TPM. It sent SHA-256 `Hash` at that limit and one byte over with the owner hierarchy, then sent 32 bytes with the lockout, NULL and owner handles in that order. All four accepted the exact limit, returned an empty ticket digest for NULL and succeeded on the final owner request.

| Engine | Advertised bytes | One byte over | Lockout as ticket hierarchy |
|---|---:|---|---|
| tpmsim platform | 1,024 | Accepted | Accepted |
| Microsoft software TPM | 1,024 | 0x1D5 | 0x3C4 |
| swtpm | 1,024 | 0x1D5 | 0x3C4 |
| Pinned wolfTPM fwTPM | 7,168 | 0x1D5 | 0x3C4 |

Target SIZE on parameter 1 and VALUE on parameter 3. Use each engine's own advertised limit. [Part 2 §§9.13 and 10.3.8](https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-2-Structures_Version-185_pub.pdf#page=122) and [Part 3 §15.4](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=124) define the types. The existing [parity row](../conformance/parity.md) covers a successful restricted signing flow only.

### Two peer differences need different decisions

| Observation | Interpretation | Proposed default |
|---|---|---|
| A valid external ECDSA signature under TPM_RH_NULL verified on both engines. tpmsim returned 10 bytes of ticket parameters. fwTPM returned 8. Our client rejected the latter. | [Part 2 §10.6.5](https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-2-Structures_Version-185_pub.pdf#page=146) describes a short NULL tuple alongside a tag-selected metadata field. The pinned peer omits that field for NULL on [output](https://github.com/wolfSSL/wolfTPM/blob/49b4e570fcb69bdb774c70e5747e694cb22409d2/src/fwtpm/fwtpm_crypto.c#L393) and [input](https://github.com/wolfSSL/wolfTPM/blob/49b4e570fcb69bdb774c70e5747e694cb22409d2/src/fwtpm/fwtpm_command.c#L16160). | Favor emitting the short NULL tuple and reading both exact forms for compatibility. Decide the public representation before coding. Non-NULL digest tickets still require the hash. |
| A first write of `0x55` to byte zero of a two-byte ordinary non-orderly NV index read back as `55 00` locally and `55 FF` on all three peers. | [Part 1 §34.2.6.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=248) allows either fill. Existing partial-overwrite tests start with a full write. | Record the difference. Preserve zero fill unless a real client needs another behavior. |

## Decisions to review before implementation

1. **What does a NULL digest ticket expose?** The current [client](../../tpmsim/digest/digest.go) has a Hash field and an Authorize method. Prefer an explicit absent hash when none was received. Keep the distinction between an observed field and an algorithm inferred from the signature. Decide whether callers need byte-for-byte round trips. A NULL ticket must never grant authority. Trial policy calculation remains a separate case.
2. **How far should ticket ownership extend?** Start with hash-check and verified tickets. Review creation and authorization tickets against the same hierarchy rules before moving them. A NULL ticket and a proof associated with the NULL hierarchy have distinct meanings. [Part 1 §11.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=84) also requires checking hierarchy availability when using a ticket. Test this where a hierarchy comes from a parameter. Handle checks alone cannot cover it.
3. **Which boundary owns malformed Go values?** A manually constructed signature with inconsistent union contents can panic in a go-tpm accessor. Separately, the client accepted a synthetic verification reply with the lockout handle as its hierarchy. Prefer a narrow conversion boundary that returns a client error for invalid values. Decide whether to retain the current typed API contract or expose a checked byte-oriented entry point. Avoid broad panic recovery.
4. **How much restructuring is justified?** Prefer small functions and types close to the existing commands. Consider sharing wire selectors if that removes a concrete client dependency. Leave the package layout, storage backend and algorithm extension model alone for now.

## Proposed order

R0 can establish the baseline independently of the public API choice. Keep behavior fixes separate from code moves so that reviewers can see which outcomes changed. R3 can be evaluated independently once the current boundaries are recorded.

| Stage | Change to evaluate | Acceptance evidence |
|---|---|---|
| R0 · Establish ticket rules | First isolate [peer setup](../../refsim/fwtpm_test.go) from sibling subtests. The filtered `tpmsim-to-wolfTPM` case currently fails on its own. Capture the two tables above. Align [Hash](../../tpmsim/attest.go), [sequence input](../../tpmsim/sequences.go) and [reported limits](../../tpmsim/capability.go). Trace issuance and consumption for both signing commands. | Run each peer case alone and in the suite. Check exact codes, first refusal with two invalid fields, owner retry, generated prefix, split input and the effect of hierarchy changes. |
| R1 · Complete one ticket round trip | Carry the selected NULL convention through device output, client decoding, client encoding and [PolicyAuthorize](../../tpmsim/external.go). Address the public signature conversion and invalid reply hierarchy separately. | Check short and extended NULL, trailing bytes, missing non-NULL metadata and mismatched hashes. Verify real and trial behavior. Reuse the same policy session after refusal. Retain the distinct Name and signing hash test. |
| R2 · Clarify responsibility | Extract only the demonstrated common rules. Separate decoding, scheme choice and primitive execution. Remove parameter-number translation where the handler can pass the actual index directly. | Read legacy Sign beside SignDigest and Quote beside CertifyCreation. Preserve fixed-scheme rules, NULL signer handling and the differing parameter positions. Test a second caller for every shared change. |
| R3 · Avoid needless signing | Evaluate a size check before signing fixed-width ML-DSA [NV evidence](../../tpmsim/nv_certify.go). Reuse [response capacity](../../tpmsim/response.go) and retain the final serialized-size check. | Prove the oversized request skips signing. Preserve earlier authorization and range errors, exact-fit frames, one-byte-over 0x3D5 and the [digest retry](../conformance/mldsa-diagnostics.md). Avoid a parallel size calculator if it would duplicate encoding rules. |
| R4 · Review and document | Complete the peer evidence, command links, consumer and audit coverage. Review command order first, then ownership, lifecycle and recovery. | Run the [repository checks](../../CONTRIBUTING.md#checks) and [fwTPM comparison](../conformance/fwtpm.md). Distinguish specification requirements, allowed variation and remaining differences. |

**Compatibility.** [Saved contexts](../../tpmsim/context_blob.go) also use [hierarchy proof lookup](../../tpmsim/tickets.go). Keep context binding and existing image readers stable. A change to proof lifetime, ticket compatibility across reopen, or durable state deserves its own decision and migration tests. Do not silently change device-local ticket calculations during a file move.

**Stopping point.** If the two flows read clearly, the measured discrepancies are accounted for and the lifecycle tests pass, stop. P6 remains subject to the [provider decision](../conformance/streaming.md). P8, per-write persistence, new compatibility switches and a general plugin system are outside this draft.
