# Post-quantum TPM support · Q0–Q5

**Proposed design for review.** Baseline [66a1fa8](https://github.com/dlski/tpmsim/commit/66a1fa85c61efe0cdb9b497c1374fdd11d77e7e12892b719f0433626e1adf886). This is the original planning snapshot. For the implemented subset, read [P0–P4 status](pqc-review.md#implementation-status). Resume with [P5 and the remaining work](pqc-next.md).

[Architecture](README.md) · [State ownership](ownership.md) · [Command guide](../tcg/working-guide.md) · [Measured behavior](../conformance/README.md)

## Product decision

A developer should be able to enroll a simulated device with an ML-KEM endorsement key (EK), activate a credential bound to an ML-DSA attestation key (AK), then verify a fresh quote outside the simulator. The same application should still work against a classical device. An observer should be able to explain a failed exchange without seeing its secrets.

Propose **one opt-in extension of the platform profile**. Keep the 24-command enrollment and 96-command platform configurations stable. Begin with ML-KEM-768 and pure ML-DSA-65 alongside RSA and ECC. These are engineering choices within the parameter families in [PTP 1.07, Table 3][ptp]. This scope makes no claim of PC Client compliance, certification, hardware equivalence or a fully post-quantum trust chain. Enabling two families on one device does not combine them in a hybrid protocol.

**First useful milestone.** A separate client loads an unrestricted ML-KEM-768 key, completes a protected encapsulation round trip and observes a restricted-key refusal. **First product milestone.** An independent verifier accepts Q4 enrollment and attestation across a restart. Hold HashML-DSA, external μ, more parameter sets, PQ-only devices, hybrid protocols and physical bus emulation for separate decisions. The default installation remains pure Go.

```text
Q0  prove client, provider and reference feasibility
 └─ Q1  settle object representation, size rules and persistence
     ├─ Q2  ML-KEM key and command pair ──────► Q4a  EK, activation, salt
     └─ Q3  ML-DSA keys and signing flows ─────► Q4b  AK, quote, certification
                                               └──► Q4c  combined enrollment
                                                     └──► Q5  external demo and evidence
    Each stage includes its own tests, trace privacy review and capability checks.
```

Q2 and Q3 can be developed independently once Q1 is stable. A blocked signature provider need not delay testing an ML-KEM EK with a classical AK. Use test-only configurations until an entire advertised operation works. Decide the public builder spelling after the first complete workflow. Avoid creating a permanent option for every experimental combination.

## Decisions to take before implementation

| Priority | Risk to retire first | Decision if the check fails |
|---|---|---|
| 1 | No independent client can encode the new public areas and reproduce their Names. | Resolve the wire contract in Q0. Leave the live object model alone. |
| 2 | The chosen provider cannot verify a streamed message with bounded state. | Continue Q2 and bounded AK work. Defer the unsupported sequence paths. |
| 3 | The EK issuer or parser cannot handle H-27. | Test key-only activation. Keep certificate-based enrollment out of the supported scenarios. |
| 4 | Existing devices would need a different primary identity or an unreadable saved image. | Use newly manufactured devices only. Treat migration as a separate compatibility project. |

## What changes in the design

| Current assumption and risk | Proposed owner and decision | What must remain true |
|---|---|---|
| **High · public areas.** [The loaded object](../../tpmsim/device.go) has a go-tpm public structure and marshalled area. The pinned go-tpm v0.9.8 lacks the new union cases. A lossy conversion can change the Name used in authorization. | The public-area codec owns a validated canonical representation. Prefer compatible upstream types if proved usable. Otherwise use a narrow internal representation for missing cases, with one common header and one type-specific payload. Validate before computing the Name. | One source for public bytes, Name, Qualified Name, authorization and inspection. Reject inconsistent encodings. Preserve existing exported signatures and classical bytes. |
| **High · key purpose.** [Creation](../../tpmsim/objects.go), [private wrapping](../../tpmsim/private_area.go) and [object images](../../tpmsim/object_image.go) assume a private key implements `crypto.Signer`. A KEM decapsulation key has a different purpose. | The object owns exactly one applicable kind of key material. Expose narrow operations for signing, decapsulation and public-only use. Keep the algorithm discriminator and material consistent at create, load and restore. | A KEM key never needs a dummy signing method. A public-only object cannot acquire a private operation. Existing sealed data, HMAC and sequence lifetimes still belong to their current owners. |
| **High · message meaning.** [Attestation](../../tpmsim/attest.go) currently hashes before signing. [Signing](../../tpmsim/sign.go) is digest oriented. A sign-and-verify round trip can pass locally with the wrong message. | Resolve the scheme at the command. Pass the exact attestation bytes to message signing. Keep digest signing explicit. The [sequence](../../tpmsim/sequences.go) owns its [restorable state](../../tpmsim/context_sequence.go), context and binding to the key required by Part 3. | Verify with an independent implementation against the exact wire message. Keep the PCR or NV digest calculation separate from signing the attestation. |
| **High · identity and recovery.** [Manufacture](../../tpmsim/manufacture.go) and [startup](../../tpmsim/startup.go) currently use 32-byte seeds. [Images](../../tpmsim/state_image.go) support versions 2–5. Changing seed rules can silently replace an EK. | The new profile owns an explicit seed policy for newly manufactured devices. Check [Part 1 §11.4][p1] against the strongest enabled algorithm. Propose 64-byte primary seeds for new PQ devices. Review hierarchy proofs, null seed, Clear and reset independently. | Preserve classical derivation and old image readers. Initially require fresh manufacture for the new profile. Reject incompatible image/profile combinations before mutation. Never pad, regenerate or silently upgrade an existing identity. |
| **High · size and effects.** [Dispatch](../../tpmsim/dispatch.go) checks a 4,096-byte command. [Capabilities](../../tpmsim/capability.go) advertise the same response size. [Context size](../../tpmsim/context_blob.go) derives from the command limit. | The resolved profile owns separate command, response, context and NV limits. The handler proves that the response fits before its first irreversible target effect. Include handles, headers, authorization and protection overhead. | An oversized result cannot silently consume a sequence, advance an audit digest or allocate an unreachable object. Follow specified error accounting. Keep transport delivery, chunk size and NV index capacity distinct. |
| **Medium · discovery.** [Registry](../../tpmsim/registry.go) currently distinguishes platform commands with one boolean. [The command index checker](../../tools/commands.go) expects upstream TPMCC identifiers and two profiles. | Resolve one immutable capability set in [the builder](../../tpmsim/builder.go). Use it for dispatch, discovery, TestParms, template validation, command attributes, inspection and documentation. Extend the checker only for the representations actually needed. | Existing profiles keep their inventory, error order and limits. Disabled commands stay undiscoverable and return the established unsupported-command result. |
| **High · diagnostic disclosure.** A KEM can return a shared secret in a successful response. | Keep an allowlist of public fields at [trace capture](../../tpmsim/trace.go), in [trace projection](../../tpmsim/trace_projection.go) and [inspection](../../tpmsim/inspect.go). The viewer formats detached data. | No secret, seed, private area, credential, session salt or unfiltered new parameter buffer in snapshots, HTML, JSON, errors or reference logs. |

Keep algorithm operations small and callable with explicit inputs. Command handlers still read in Part 3 order and choose the first refusal. The TPM coordinates handles, authorization, the response and audit. No second dispatcher, general provider framework, new product module or public key hierarchy is planned.

## Q0 · Resolve feasibility before changing the simulator

Produce a short evidence table per workflow with the pinned versions, tested parameter set, command and structure references, observed result and remaining gap. The following are inputs to Q0, not completed proofs.

1. **Wire client.** Check a current upstream go-tpm release against the module pin. Require round trips for public areas, signatures, ciphertext, command codes and Names. Compare exact bytes with an independent client. If the bindings are missing, use a small test client over the existing transport with separate fixtures. Keep it independent from the simulator codec. Decide whether a maintained typed client is needed before offering the workflow to application developers.
2. **Pure-Go provider.** Exercise [Go ML-KEM][go-kem] and [Go ML-DSA][go-dsa] with `CGO_ENABLED=0`. Verify supported parameter sets, seed import, public encoding, signing context, randomness and failure semantics on the supported Go versions. Record the Go cryptographic module configuration. The inspected Go 1.27.0 ML-DSA API accepts μ for signing, but verification accepts a message and context. Prove a bounded-memory signing **and** verification path with a maintained implementation, including context save and reload. If unavailable, keep sequenced ML-DSA disabled and separately evaluate bounded attestation messages. Do not retain an unbounded message or rely on private Go internals.
3. **Independent checks.** Start with [NIST validation vectors][vectors] for the selected algorithms. Probe an exact build of the [TCG reference][tcg-ref] and the existing [reference suite](../../refsim/README.md) for the actual algorithms, parameters and commands. Evaluate [wolfTPM examples][wolf] as an independent client. Record unsupported cases separately. A client, a primitive vector and a TPM engine test establish different things. Do not count a skipped comparison as parity.
4. **Certificate feasibility.** Verify that an independent parser and issuer can read and write a real H-27 ML-KEM public key and the required EK certificate extensions. Go 1.27.0's local `crypto/x509` has ML-DSA support but no corresponding ML-KEM public-key path was found. Check a maintained pure-Go alternative and the public certificate/issuer contracts before changing [EK provisioning](../../tpmsim/ek.go). A test-only external issuer can validate fixtures. It cannot satisfy a runtime dependency.
5. **Application and size budget.** Capture request, response, authorization, object, context and certificate sizes for Q2–Q4. Check the client transport as well as both simulator transports. Include maximum legal combinations and one byte beyond each bound. Decide and document the new limits from these measurements. Keep the original capability values in the old profiles.

**Stage complete when** the evidence table identifies a viable client/provider pair for the first workflow, an independent check per claimed operation, the certificate path or explicit deferral, and a reviewed size table. An unresolved dependency blocks its feature. Keep the associated capability off. If no client can independently exchange a public area and Name, stop before refactoring the object model. No local implementation of a cryptographic primitive is proposed.

### Size examples to use in Q0

| Case | Payload bytes before TPM framing | Consequence |
|---|---:|---|
| ML-KEM-768 public key / ciphertext | 1,184 / 1,088 | Both exceed a 1,024-byte chunk. Check each Part 2 field's actual limit. |
| ML-DSA-65 public key / signature | 1,952 / 3,309 | A signature alone fits 4,096. A response containing that signature and 1,024 bytes of certified NV data already exceeds it. |
| ML-DSA-87 signature | 4,627 | Tests the design's headroom. Leave the parameter set off in the first version. |
| EK certificate storage | Current NV index maximum 2,048 | Measure the complete DER. PTP 1.07 lists an 8,500-byte minimum index maximum. A larger index can still be read in smaller NV transfers. |

Sources for byte counts and profile limits are [Part 2, Tables 205–211 and 217][p2] and [PTP 1.07, Tables 7–8 and the TPM properties table][ptp]. A profile requirement and a measured simulator limit are separate facts.

## Q1 · Prepare shared boundaries without advertising PQC

1. Record a baseline for both existing profiles. Save synthetic public areas, Names, command attributes and fixed-property responses, plus old image and context tests. Record which outputs are intentionally random. Inventory uses of `object.Public`, `object.Priv`, `tpm2.Unmarshal`, signer type assertions, template checks and private wrapping.
2. Introduce the smallest public-area and private-material changes needed by Q2. Migrate one classical path at a time through CreatePrimary, Create, Load, LoadExternal, ReadPublic, context save/load and persistence. Audit Duplicate, Import, ObjectChangeAuth, PolicySigned and other callers for assumptions. Explicitly refuse unsupported combinations according to the command. Do not silently widen child or parent permissions.
3. Put fixed-size checks next to their Part 2 fields and dynamic budgets in the resolved profile. Model new algorithm selectors, parameters, public unions and signature formats using [Part 2, Tables 205–211, 217–219 and 230–232][p2]. Apply the empty scheme alternatives from [errata §2.3][err]. Review advertised revision, errata level and year under §2.1, including custom vendor settings. Keep the existing defaults.
4. Define image compatibility before writing a new format. Use a new version only for state older readers cannot represent. Bind the required capabilities and key kind to that state. Validate the public area, key material, hierarchy, Name and profile before publishing restored objects. Persist the specified private seed representation in sensitive storage, never an implementation's expanded key. Keep host images, wrapped children and command contexts distinct.
5. Check every larger field through authorization, parameter encryption, command/session audit, transport, inspect and trace. Add synthetic failure cases before integrating a provider. Preserve `Options.Seed` for repeatable test identities and the documented [randomness contract](../../tpmsim/api.go). Go's ML-DSA signing API ignores the reader argument. Test randomized results by verification.

**Stage complete when** both original profiles pass their tests and reference comparisons and can still reopen old images. An unsupported profile/image pair fails without overwriting the image. No new capability is visible on the two existing profiles. A reviewer can follow one unchanged RSA and ECC creation path without reading the PQC command code.

## Q2 · Prove the unrestricted ML-KEM command pair

Follow [Part 1 §47][p1], [Part 2 Tables 205–207 and 232][p2] and [Part 3 §§14.10–14.11, Tables 60–63][p3].

- Introduce ML-KEM-768 public and private key material using the proven provider. Exercise create/load, public-only use, Name calculation, persistence, context reload and flush. Verify that restoration reproduces the same public key. Gate `TestParms` and algorithm discovery with actual support.
- **Encapsulate.** Resolve the recipient public key, check its allowed role, finish parsing, perform the public operation and protect the response when requested. Independently recover the shared value in the test client.
- **Decapsulate.** Authorize the private key, enforce the Part 3 unrestricted decrypt role, check the ciphertext field and use the provider. Exercise the reverse direction with an independent producer. Keep a malformed TPM field distinct from a correctly sized input handled by the provider. Preserve the standardized provider behavior.
- Negative cases include public-only private use, wrong object family, a restricted EK presented to Decapsulate, missing authorization, bad length and disabled profile. Check the full response code and a following command on the same object. Test protected responses and absence of shared secrets from traces.

**Stage complete when** both directions pass with an independent peer and ordinary transports. Observe the same public identity after save/reopen. Direct KEM command success proves only this pair. It does not establish credential activation or session salting.

## Q3 · Separate message signing from digest signing

Follow [Part 1 §46][p1], [Part 3 §§17.5–17.7 and 20.1–20.7][p3] and [errata §§2.2–2.5][err]. Deliver and test these as separate changes.

| Operation | Design decision | Proof required |
|---|---|---|
| ML-DSA-65 key lifecycle | Use pure message signing first. A 32-byte ML-DSA private seed and a 64-byte ML-KEM private seed are different from a hierarchy's primary seed. | Recreate, reload and verify against an independent public key. Exercise public-only verification. |
| SignSequenceStart → SequenceUpdate → SignSequenceComplete | Keep binding, scheme, context and incremental state on the sequence object. Start does not authorize the signing key. Completion performs that check. Apply the permitted x509sign check at start. | Vary chunk boundaries and context, change the key between start and finish, exercise bad authorization, restricted-key rules, context save/load, flush and handle reuse. Verify required retention or consumption after each result. |
| VerifySequenceStart → SequenceUpdate → VerifySequenceComplete | Share the existing sequence inventory and resource limits. Require bounded verification and a restorable representation under the selected provider. | Verify an independently signed multi-chunk message and reject a changed message or signature. Observe bounded storage as the message grows. |
| SignDigest and VerifyDigestSignature | Introduce the v185 commands with supported schemes, including classical regressions. Keep legacy Sign and VerifySignature behavior. Pure ML-DSA with external μ disabled cannot use these digest commands. Restricted pure ML-DSA cannot use SignDigest even if external μ is enabled. | Check the scheme/key matrix and exact refusals. Keep external μ off under [PTP errata §3.2][ptp-err]. If added later, follow Library errata §2.5 for the verified ticket. |
| HashML-DSA | Treat it as a distinct optional scheme. Require a supported implementation and independent vectors before scheduling. | An ordinary hash passed to pure ML-DSA does not establish HashML-DSA support. |

If a provider explicitly reports the ML-DSA retry limit, apply `TPM_RC_NO_RESULT` and preserve the original sessions per §2.4. Simulate that provider outcome in a test. Keep unrelated provider errors distinct. Do not introduce retries around an already committed action.

**Stage complete when** independent verification covers every advertised scheme and input form, including failure and session effects. If streaming verification remains unresolved, record the missing command support and keep Q4b limited to the bounded attestation paths proved separately.

## Q4 · Make the product workflow work end to end

### Q4a · Endorsement and protected sessions

- Build the [EK Credential Profile 2.7 §5.4.6.5, Table 13][ek] H-27 storage template and exercise its policy, Name algorithm and symmetric parameters. Provision the ML-KEM-768 certificate at `0x01C00062` only after issuer and parser checks. Check the public key against a freshly recreated primary and validate required extensions, key usage, issuer and chain independently. Preserve the copy guarantees of [EKPublic and EKCertificate](../../tpmsim/api.go) and check EK algorithm selection, provisioning faults and saved images. Exercise multi-read NV retrieval, Clear, reset, reopen and an intentionally mismatched test certificate.
- [MakeCredential](../../tpmsim/attest_extra.go) currently calls a low-range RSA/ECC helper. Keep that exported contract stable. The new path uses the restricted, labeled KEM from [Part 1 §§8.4.5.2 and 47.4][p1]. Keep credential activation and salted session setup as separate callers with their own labels and refusal order. Review duplication separately before enabling it.
- Drive MakeCredential and [ActivateCredential](../../tpmsim/credential.go) from an independent issuer with a real object Name. Check wrong Name, wrong key and unsatisfied policy. For [StartAuthSession](../../tpmsim/session_start.go), prove the salt with a subsequent protected operation. A successful session start alone is insufficient.

### Q4b · Attestation

- Introduce an ML-DSA-65 restricted AK. Verify a fresh challenge and the exact signed `TPMS_ATTEST` bytes in an independent client. Test Quote, Certify and CertifyCreation. Review GetTime, session audit, command audit and NV certification at the same shared signing boundary. List every unsupported combination.
- Apply [errata §§2.6–2.8][err]. With no scheme hash, Quote and digest-form NV_Certify use the signing key's Name algorithm. A null Name algorithm there gives `TPM_RC_SCHEME`. When permitted for oversized data-form NV_Certify, report `TPM_RC_SIZE` at the size parameter and demonstrate the digest form. Include a successful protected response near the limit.

### Q4c · Combined acceptance scenario

1. Manufacture from a synthetic test CA. Discover algorithms and limits. Read and verify the EK certificate, recreate the EK and compare the public key.
2. Create an AK. Have an external issuer bind a fresh credential to its Name. Activate through the intended authorizations. Compare inside the test without logging the credential.
3. Quote selected PCRs with a fresh challenge. Verify the signer, challenge, selected bank, PCR digest and signature outside tpmsim. Change one PCR, issue another challenge and verify the new result.
4. Persist the intended objects, close, reopen and repeat with fresh sessions. Check the stable identities and rejection of stale transient handles. Repeat with a classical EK and AK as a control, then each supported mixed pairing.

**Stage complete when** an external client demonstrates the entire flow and produces privacy-safe evidence, including a failed policy and failed verification. If the certificate path is blocked, report an independently tested key-only activation experiment. Keep EK certificate provisioning and complete enrollment marked unavailable.

## Q5 · Make the result usable and reviewable

- Extend [tpmaudit](../../tpmaudit/README.md) with algorithm, parameter set, key purpose, scheme, public lengths, certificate status, sequence progress and the first refusal. Reuse existing object lifetimes, views and TCG references. Recheck redaction in JSON, HTML, Go inspection, success and failure traces with unique synthetic markers.
- Provide a short Go example and an external consumer test. Run through the normal transport without privileged access. Show the supported client version and public evidence of credential activation and quote verification. Test against the private checkout without requiring a release tag.
- Update the Part 3 directory, audit command references, profile matrix and [parity evidence](../conformance/parity.md). Preserve the historical 96-command comparison separately. Mark a case `Local` until the evidence justifies a reference claim. Record client-only interoperability separately and name any additional reference engine explicitly.
- Measure command sizes, worst-case transient and persistent allocations, sequence memory, context size, retained trace size and elapsed time. Compare classical behavior with the baseline and run trace on/off. Keep simulated timing separate from provider execution time.

**Stage complete when** a new developer can reproduce the example and diagnose a refusal using public data. A reviewer can trace every advertised feature to a clause, a successful exchange, an exact refusal, an observable subsequent effect and the stated level of independent validation.

## Execution and review

| Work that can overlap | Work that must be coordinated |
|---|---|
| Q0 client and reference probes, provider checks, certificate fixtures and size accounting | One reviewer resolves the required profile, provider gaps and compatibility choices before Q1. |
| Q2 KEM operations and Q3 signing operations after Q1 | One owner integrates common object, state, registry and capability changes. Keep each command in Part 3 order. |
| Q4a credential and Q4b quote tests, plus Q5 viewer fixtures | Q4c waits for both paths. Finalize public options, docs and examples against the tested combination. |

Use [the repository checks](../../CONTRIBUTING.md#checks) for each affected module. Run `make check-commands test test-consumer vet` at integration, then `make race fuzz-smoke test-swtpm` before accepting a stage that changes behavior. Record skipped engines and run independent PQC cases separately. Keep native dependencies in the reference harness. Review first against the TCG tables and errata, then against state ownership, failure effects, privacy and backward compatibility.

A stage can be paused with the prior configuration still usable. Keep experimental capabilities off until their checks pass. Preserve the original image when testing upgrades. Reverting code that wrote a new image requires a compatible reader or a saved pre-change copy. No release, migration of existing devices or change to repository visibility is part of this plan.

## Source baseline

- [TPM Library v185][library] · [Part 1][p1] · [Part 2][p2] · [Part 3][p3] · [Library errata v1][err].
- [PC Client PTP 1.07][ptp] · [PTP errata v1.1][ptp-err] · [EK Credential Profile 2.7][ek]. PTP adds platform, resource and transport requirements beyond the Library. Count applicable commands and parameter sets separately.
- [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) · [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) · [NIST ACVP examples][vectors]. These validate algorithm behavior separately from TPM framing and policy.
- [Go ML-KEM][go-kem] · [Go ML-DSA][go-dsa] · [go-tpm v0.9.8](https://pkg.go.dev/github.com/google/go-tpm@v0.9.8/tpm2). Recheck the exact selected toolchain and client during Q0.

[library]: https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification
[p1]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf
[p2]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf
[p3]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf
[err]: https://cdn.trustedcomputinggroup.org/production/Eratta_Trusted_Platform_Module_2_0_Library_Version_185_pub_17260f83c0.pdf
[ptp]: https://cdn.trustedcomputinggroup.org/production/PC_Client_Specific_Platform_TPM_Profile_for_TPM_2p0_v1p07_Pub_5643562943.pdf
[ptp-err]: https://cdn.trustedcomputinggroup.org/production/TCG_Errata_v1_1_for_PTP_1_07_pub_f1aca71996.pdf
[ek]: https://cdn.trustedcomputinggroup.org/production/TCG_EK_Credential_Profile_for_TPM_Family_2_0_Level_0_Version_2_7_Pub_cafa3d55b0.pdf
[go-kem]: https://pkg.go.dev/crypto/mlkem
[go-dsa]: https://pkg.go.dev/crypto/mldsa
[tcg-ref]: https://github.com/TrustedComputingGroup/TPM
[wolf]: https://github.com/wolfSSL/wolfTPM/blob/master/examples/pqc/README.md
[vectors]: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
