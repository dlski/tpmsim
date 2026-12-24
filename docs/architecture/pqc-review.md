# Architecture review · Selecting TPM capabilities

**Recommendation.** Keep independent builder choices for key exchange and signing. Resolve their consequences once per device at `Open`. Use a strategy only where two implementations can fulfil the same operation. The first useful boundary is attestation signing.

## Implementation status

The following changes are in place for classical devices, [ML-KEM-768](mlkem.md) and [ML-DSA-65](mldsa.md).

| Step | Where to read | What to verify |
|---|---|---|
| P0 | [Storage parent](../../tpmsim/object.go) and [Create and Load](../../tpmsim/objects.go) | Both reject signing parents at handle 1. [Local cases](../../tpmsim/conformance/parent_role_test.go) cover ECC and ML-KEM children. [Reference cases](../../refsim/parent_role_test.go) cover ECC. |
| P1 | [Device profile](../../tpmsim/profile.go) | Open resolves limits, seed derivation, default revision, creation encoding and image version. [Compatibility tests](../../tpmsim/conformance/device_profile_test.go) pin the existing ECC values across reopens. |
| P2 | [Public area](../../tpmsim/public_area.go) | One decoded value carries the algorithm selector and its union. [Round trips](../../tpmsim/public_area_test.go) preserve full public bytes. |
| P3 | [Attestation](../../tpmsim/attest.go), [message signing](../../tpmsim/sign.go) and [response capacity](../../tpmsim/response.go) | Verify the exact signed statement, protected NV certification at the limit and [retry after refusal](../../tpmsim/response_test.go). |
| P4 | [ML-DSA-65 attestation](mldsa.md) | [Enroll and verify a quote](../../examples/mldsa/main.go), then check [PCR changes and persistence](../../tpmsim/conformance/mldsa_test.go). |
| P5 | [Peer](../conformance/fwtpm.md), [streaming](../conformance/streaming.md) and [diagnostics](../conformance/mldsa-diagnostics.md) | Compare both engines, check the provider boundary and retry NV certification. |
| P6 | [Sequence gate](pqc-next.md) | Closed pending bounded verification. |
| P7 | [Classical digest commands](digest.md) | Verify a signature with a fixed scheme and use the ticket to authorize a policy. |

The dispatcher checks all successful payloads before response protection and audit commit. An action with variable output and state changes must also check capacity before publishing its effects. The dispatcher cannot roll back a completed action. The tests lower the private response limit to exercise those paths. Device limits remain fixed for callers.

The [P5–P8 plan](pqc-next.md) covers independent TPM comparisons, streaming feasibility and remaining optional work. The findings below record the original review before P0–P4. Links point to the current source.

---

## Fix first · parent eligibility depends on the child family

I ran `TPM2_Create` with the owner ECC storage template and the signing-only ECC AK template from the [example](../../examples/mlkem/main.go). Both parents were created with `CreatePrimary`. On a device with ML-KEM enabled, I observed these results.

| Parent | ECC signing child | ML-KEM-768 child |
|---|---|---|
| ECC storage primary | Success | Success |
| ECC restricted signing primary | **Success, unexpected** | `TPM_RC_TYPE` at handle 1 |

The classical platform device also accepted the ECC child under the signing primary. The Microsoft software TPM in the repository’s `go-tpm-tools` v0.4.11 reference harness accepted the ECC storage parent and rejected the ECC signing parent with `0x18A` (`TPM_RC_TYPE`, handle 1). The reference comparison covered the ECC child only. [Part 3 §12.1.1](https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=63) requires a loaded decryption key with both public and sensitive parts. This is a simulator conformance finding. No inference about hardware follows from it.

[createChild](../../tpmsim/objects.go) relied on the former `canWrap` helper, which admitted all non-ML-KEM types at that check. The ML-KEM child path also checks the parent's restricted and decrypt attributes. Move the shared parent facts to the object owner. Keep the command's refusal order and error position in the handler. Review `Load` against its own rules before sharing the guard. Avoid applying one blanket predicate to all private-key operations.

Add the four cases above to conformance tests. Pin the reference result for the ECC case, check subsequent use of both parents, and keep the original enrollment and platform profiles under regression test. Make this a separate behavior change before the architectural work.

## What changes today

I manufactured fresh platform devices with a fixed test seed, only `EKECCP256` selected for certificate issuance, and the same owner `ECCSRKTemplate`. I used an empty creation PCR selection. Only `WithMLKEM()` differed. A second ML-KEM device reproduced the first one's ECC Name and creation data.

| Observation | Platform | Platform with ML-KEM |
|---|---:|---:|
| Provisioned certificates | 1 | 1 |
| Maximum NV index size | 2,048 | 8,500 |
| Maximum NV transfer | 1,024 | 1,024 |
| ECC creation data, bytes | 55 | 23 |

The ECC primary Names differed across configurations. [Manufacture](../../tpmsim/manufacture.go) changes the hierarchy derivation. [Creation](../../tpmsim/objects.go) changes how an empty PCR digest is encoded. [Open](../../tpmsim/lifecycle.go) also changes the default reported revision. These are compatibility decisions. Preserve the observed behavior for existing callers. Naming the rules separately makes it possible to reason about an ML-DSA-only device without implicitly provisioning H-27 or enabling the KEM commands.

## Four findings, in implementation order

### 1. Separate device rules from individual algorithms

`WithMLKEM` currently selects both the family and a group of shared device behaviors. Adding `|| mlDSA` to each caller would make the next family difficult to audit.

Keep the [builder](../../tpmsim/builder.go) as the public entry point. Use a small private value for the requested families. Resolve it alongside `Profile` into the effective settings used by the device. Plain named fields suffice. Keep configured identity, clock and resource settings in `openConfig`. Keep one owner for each setting.

```text
Profile + requested families + host options
                  |
                 Open
                  |
          effective device rules
          /          |           \
  command gates   key families   limits and identity rules
       |              |                   |
  dispatcher     object codecs      manufacture or restore
       \              |                  /
       GetCapability, TestParms and public inspection
```

| Builder choice | Effective behavior | Certificate defaults on a fresh device |
|---|---|---|
| `Open()` | Existing enrollment, 24 commands | L-1 and L-2 |
| Platform | Existing platform, 96 commands | L-1 and L-2 |
| `WithMLKEM()` | Platform and ML-KEM-768, 98 commands | L-1, L-2 and H-27 |
| `WithMLDSA()` | Platform and tested ML-DSA-65 signing paths | L-1 and L-2 |
| Both | Both families on one device | L-1, L-2 and H-27 |

Preserve builder order independence and explicit `WithEKAlgs` selection. Expose one method per useful family for now. Decide the shared rules for new devices once, including hierarchy material, creation encoding and response capacity. Keep the vendor revision a reported property. Changing that number must never activate a command.

[Command discovery](../../tpmsim/command_attributes.go) and [dispatch](../../tpmsim/dispatch.go) already use `command.enabled`. Retain the single Part 3 registry. When another family adds dedicated commands, express a command's requirement there. A shared command such as `Quote` still dispatches on a classical device. Its key and scheme checks decide which forms are allowed. Keep [the directory generator](../../tools/commands.go) and [viewer inventory test](../../tpmaudit/command_names_test.go) in step. Today both know about ML-KEM specifically.

### 2. Give each public area one interpretation

[readPublic](../../tpmsim/public_area.go) originally returned a go-tpm public value and an optional ML-KEM value. For ML-KEM the first value contains only the common header. [prepareChild](../../tpmsim/objects.go) already accepts both. Adding a third parallel argument would make it easier to marshal the wrong value.

When adding the second unsupported union, have the decoder return one private value. Use the TPM algorithm selector as its discriminator. Its constructor should be the only way to produce a matching header, family parameters and canonical bytes. Keep typed go-tpm decoding for supported families. Preserve the original template until generation fills the public key. Once loaded, the final public bytes determine the Name, public read, wrapping association and inspection.

Keep `mlkem768` as client glue. Keep signing keys, decapsulation keys and public-only objects distinct. A small exhaustive switch remains readable. Use positive checks for each supported key role so a new family cannot inherit storage rights by default.

### 3. Put the signing decision next to the bytes being signed

[Quote](../../tpmsim/attest.go) uses `sc.hash` both to digest PCRs and to hash the attestation before signing. [NV_Certify](../../tpmsim/nv_certify.go) uses it for the certified digest. [Additional attestation commands](../../tpmsim/attest_extra.go) also expect a hash and have their own NULL-signer and error-position rules.

For a real signer, resolve the permitted scheme once. Separately decide how to digest the attested data and how to sign the marshalled statement. Follow the [v185 errata referenced in the plan](pqc-plan.md#source-baseline) for the applicable Name algorithm rules. Preserve NULL-signer behavior where allowed.

```text
Quote
  resolve signer and scheme
  compute the selected PCR digest
  marshal TPMS_ATTEST once
  sign those exact bytes
    RSA or ECC     hash and use the existing digest signer
    pure ML-DSA    pass the message to the message signer
  encode the signature for that scheme
```

This is where the Strategy pattern fits. Start with a function that switches on the resolved scheme. An interface earns its place if another provider can perform the same operation, or if an implementation has its own lifecycle. Give it only the inputs needed for that operation. Keep handles, policies, response codes, audit and session effects in the simulator. The [Go ML-DSA API](https://pkg.go.dev/crypto/mldsa) accepts message bytes. Sharing a `crypto.Signer` type alone does not establish the meaning of its input.

### 4. Check the complete exchange before committing its effects

The [frame decoder](../../tpmsim/dispatch.go) limits input to 4,096 bytes. [Capabilities](../../tpmsim/capability.go) advertise that value for both directions. [Response assembly](../../tpmsim/response.go) computes the outgoing length but has no general limit check. A 3,309-byte ML-DSA-65 signature plus 1,024 NV bytes would require 4,333 bytes before headers, attestation fields or sessions. This is a future integration constraint. The review did not reproduce an oversized ML-KEM response.

Keep command, response, context and NV transfer limits distinct. Derive a context limit that permits both save and reload. For a variable-size action, account for the response header, handles, parameter sizes, signature and session area before its first irreversible target effect. Use the command's specified refusal when needed. A check only in `okResponse` would be too late. For example, [GetCommandAuditDigest](../../tpmsim/command_audit.go) can clear the digest before response assembly. Preserve the original order of authorization and its defined failure effects.

## What should be tunable

| Decision | Owner | Recommendation |
|---|---|---|
| Available command families and parameter sets | Resolved profile | Select at open. Advertise only tested combinations. |
| EK certificates, CA and vendor identity | Manufacture | Keep distinct from algorithm support. Restored identity comes from the image. |
| Image readability | Image codec and restore | Keep existing v2–v6 behavior. For a future format, separate the encoding version from the requirements of saved state. Check those requirements before publishing objects. |
| Slots, NV transfer limits and documented device quirks | Existing options and profile | Keep typed settings. Add a named preset when a measured device needs several together. |
| Delay and clock behavior | Host simulation | Keep tests fast by default. `WithTraceTiming` measures, `FaultSlow` injects a delay. A future measured latency model belongs here. |
| Faults, inspection and viewer | Existing per-device test and observation state | Keep detached observations and per-open lifetimes. No provider should receive the whole TPM or a callback into its lock. |

Avoid a public `PQCProvider`, runtime registration or plugin-owned state images. Key exchange and signing can both be active in the same request flow. They are complementary capabilities. A plug-in replacing the whole family would also have to coordinate compatibility, discovery and state ownership.

## Suggested acceptance sequence

1. **Freeze compatibility.** Pin the ECC comparison above, builder order, capability responses, explicit EK selection, existing image reopen and failed reopen without file replacement. Compare the public view with command discovery and actual dispatch.
2. **Prepare the shared paths.** Introduce the public-area value and explicit parent eligibility. Separate the attestation data digest from signature input. Run the existing RSA, ECC and ML-KEM cases before adding ML-DSA.
3. **Prove one new application flow.** Create an ML-DSA-65 AK. Activate it with H-27, verify a fresh quote outside the simulator, change one PCR, reopen the device and repeat. Include a classical EK with the new AK and a new EK with a classical AK as controls.
4. **Exercise limits and refusals.** Check protected exchanges, data and digest forms of NV certification, an oversized result, the resulting audit state, wrong key and policy, and trace privacy. Test both transports.
5. **Decide on streaming independently.** [Existing sequence state](../../tpmsim/sequences.go) and [context save](../../tpmsim/context_sequence.go) have bounded size. Require a supported, restorable implementation for sign and verify sequences before advertising them. Keep a bounded attestation implementation useful on its own.

The original review ran both public API comparisons, the Microsoft ECC control, the focused builder, profile and ML-KEM conformance tests, and `make check-commands`. It did not implement ML-DSA or establish parity with an independent PQC-capable TPM.
