# Behavioral scope

The simulator implements selected TPM 2.0 behavior for Go tests. Its [command index](../tcg/commands.md) follows [TCG TPM Library Part 3 v185](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf). The 96 platform commands cover the mandatory names in [PC Client 1.06, Table 12](https://medias.cdn.trustedcomputinggroup.org/production/PC_Client_Specific_Platform_TPM_Profile_for_TPM_2p0_Version_1p06_pub_dfe1482304.pdf#page=34). Profiles, the reported revision property, and the document revision used for navigation have distinct purposes.

The [parity table](parity.md) lists one executable case per command and links each of the 96 platform commands to a case on both software references. The [wolfTPM comparison](fwtpm.md) covers the four optional commands and selected ML-DSA paths. [OpenSSL checks](../architecture/mlkem.md#evidence) cover interoperability separately. The entry count is a discovery measurement. Full parameter coverage, conditional profile support, physical firmware behavior and certification remain outside that claim.

| Area | Scope |
|---|---|
| Enrollment | 24 commands. Passwords and unsalted policy or trial sessions. Historical signer Name and nonce behavior. |
| Platform | Adds measured boot, HMAC and protected sessions, hierarchy controls, typed NV, contexts, persistence, signed session and command auditing and selected migration operations. |
| [ML-KEM](../architecture/mlkem.md) | 98 commands. Platform plus ML-KEM-768 encapsulation and decapsulation. The default revision is 185. Saved images require the same builder option. |
| [ML-DSA](../architecture/mldsa.md) | Restricted ML-DSA-65 attestation on the existing platform commands, with optional ML-KEM. Version 7 images require matching families. Streaming, external μ and digest-based ML-DSA operations are disabled. |
| [Digest commands](../architecture/digest.md) | Platform plus sign and verify for fixed-scheme RSA and ECDSA. 98 commands alone or 100 with ML-KEM. Digest tickets bind the signing hash for PolicyAuthorize. |
| Refusals | A short command buffer returns COMMAND_SIZE. Microsoft returned INSUFFICIENT for the two-byte frame. See the [NV write limits](#differences-by-command) for the enrollment exception. |
| Device model | Locality zero, whole-bank allocation with SHA-256 retained, in-place STATE resume, immediate NV updates, simulated timing and lockout. No physical-presence signal, wear or firmware upgrade. |
| Keys and migration | Issued EK certificates use RSA-2048, P-256 or, with the extension, ML-KEM-768. Tested migration uses a P-256 signing child, RSA-2048 storage parent, SHA-256, AES-128-CFB outer protection and NULL inner wrapper. General migration templates, private LoadExternal and XOR protection are outside this scope. |
| Persistence | Images, saved contexts and ordinary wrapped blobs are simulator-specific. Enrollment can read older plaintext test blobs. Treat all images as confidential. |

## Interpreting a result

* The [architecture baseline](../architecture/README.md#tcg) follows TCG command processing. [Part 3 §5.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=30) distinguishes a forbidden session area (AUTH_CONTEXT) from an unknown command tag (BAD_TAG). For an allowed sessions tag, the minimum authorization area is nine bytes. Both profiles reject a shorter area with AUTHSIZE (0x144). Both [software references](../../refsim/capability_parameter_end_test.go) return SIZE (0x095) for the zero-length case. See the [framing checks](../../tpmsim/conformance/session_area_test.go).
* [Measurement and credential rules](../architecture/README.md#when-the-reply-uses-a-different-credential) govern which state a successful response describes. [Saved contexts](../architecture/README.md#which-resource-does-contextload-restore) include public-only keys and hash, HMAC and event sequences.
* The enrollment profile draws response nonces after the action for compatibility. A failed draw can follow an observable effect. The platform profile draws them before the action. See [the paired failure tests](../../tpmsim/conformance/trace_test.go) and [Part 1 §36.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=265).
* Platform supports protected GetTestResult and PolicyGetDigest responses, protected PolicyPCR input and both directions for StartAuthSession and PolicySecret. [The reference tests](../../refsim/command_sessions_test.go) check acceptance and response authentication. Empty first buffers exercise framing only. PolicySecret does not issue reusable tickets for negative expiration. Platform PolicyTicket can redeem tickets issued by PolicySigned.
* [State files](../../tpmsim/state_file.go) are host snapshots. The device makes changes visible in memory at command completion. A successful Close with a configured path publishes the host file. Do not infer persistence across process loss from a successful NV write.
* For signatures without a scheme hash, consult [v185 errata §§2.6–2.7](https://cdn.trustedcomputinggroup.org/production/Eratta_Trusted_Platform_Module_2_0_Library_Version_185_pub_17260f83c0.pdf#page=7) before extending Quote or NV_Certify. The current signing profile uses a scheme hash.

## Policy, hierarchy and migration comparisons

* In [measured unsealing](../../refsim/reauth_test.go), the caller combines endorsement authorization with a SHA-256 PCR 7 assertion. It unseals a fixture, prepares the same policy again and extends PCR 7. The next unseal must fail with `PCR_CHANGED`.
* The [owner approval test](../../refsim/owner_policy_test.go) checks the signing authority, verification ticket, approved digest and actual persistence of a key. Reusing the policy session requires a fresh approval. The [NV test](../../refsim/lockout_test.go) rotates the index credential and compares failure counts through lockout and administrative reset. [Recovery over time](../architecture/README.md#which-credential-is-locked) is tested locally. Enrollment retains its original fixed countdown. When an older platform image records lockout with a zero failure count, the loader restores the threshold and uses the remaining ordinary interval, or a full interval if none was recorded.
* The [migration test](../../refsim/migration_test.go) runs within each device and in both directions between tpmsim and each reference. The sender loads the receiver's RSA public area, binds the destination Name with `PolicyDuplicationSelect` and rejects the wrong parent. The receiver rejects a damaged duplicate, then imports the intact one. The test checks the original public Name and verifies a signature on the host. This evidence covers only the migration profile above.

### PolicyTemplate ordering

[TCG Part 3 §23.21](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=258) makes the Name hash and template restrictions mutually exclusive. In a fresh SHA-256 policy session, tpmsim and Microsoft return `TPM_RC_CPHASH` for `PolicyNameHash → PolicyTemplate` and preserve the digest. The tested swtpm 0.10.2 with libtpms 0.10.3 accepts the second command and extends the digest. All three reject the reverse order. The [comparison](../../refsim/restrictions_test.go) checks both outcomes explicitly. This observation is specific to the tested builds.

## Lifecycle comparisons

The [startup test](../../refsim/lifecycle_test.go) extends SHA-256 PCRs 7 and 16 and saves a policy session plus two primary objects. It reads Clock and PCRs again after each transition. The Microsoft wrapper provides only the reset pair. The [swtpm runner](../../refsim/swtpm_test.go) starts a separate process on the same state directory for each power-up. tpmsim uses a single open platform instance.

| Shutdown → Startup | Saved contexts that load | Platform PCR counter | Microsoft | swtpm 0.10.2 here |
|---|---|---|---|---|
| CLEAR → CLEAR (reset) | None | 23 → 21 | 23 → 21 | 21 → 20 |
| STATE → CLEAR (restart) | Policy and ordinary object | 23 → 44 | Untested | 21 → 41 |
| STATE → STATE (resume) | Policy and both objects | 23 → 28 | Untested | 21 → 25 |

The [PCR test](../../refsim/pcr_state_test.go) separates digest bytes from counter behavior. Our profile starts at 21 and counts PCR 16. The tested libtpms profile starts at 20 and changes PCR 16 without counting it. [Part 1 §14.9](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) allows profile-specific exceptions. On resume all 16 saved PCRs escape rebuilding. The remaining tracked registers add five or four updates respectively. A host [checkpoint](../../tpmsim/conformance/state_path_test.go) only carries persistent data. Its tests cover visibility, failed publication, retry and corruption. Device power loss and filesystem durability are outside those tests.

## Credential and capability behavior

- When a policy requires the protected credential, PolicyPassword and PolicyAuthValue observe ordinary lockout. [The control cases](../../refsim/protected_policy_lockout_test.go) cover policies without a credential and indices exempt from DA protection.
- [Object creation and rotation](../../refsim/object_auth_size_test.go) and [NV definition and rotation](../../tpmsim/nv_auth_normalization_test.go) first check the 64-byte wire limit on parameter 1. They then trim trailing zeros and check the remaining length against the index's Name algorithm. For SHA-256, 32 bytes followed by 32 zeros fit. One more padding byte exceeds the wire limit.
- [Direct passwords and PolicyPassword](../../refsim/protected_policy_lockout_test.go) ignore trailing zeros on both sides of the comparison. Leading and interior zeros remain significant. An oversized session credential returns SIZE at the offending session without counting a failed password attempt. Earlier images load without rewriting stored credentials.
- In the platform profile, [TPM_PT_PERMANENT](../../refsim/permanent_flags_test.go) reports disableClear in bit 8 and inLockout in bit 9. [NV inventory](../../refsim/variable_nv_inventory_test.go) counts a counter as soon as it is defined.
- [Password sessions](../../refsim/command_boundaries_test.go) require an empty nonce. A nonempty nonce through 64 bytes returns NONCE. A longer nonce fails decoding with SIZE. Both errors identify the session. This field is separate from the nonceTPM parameter of [PolicySecret](../../tpmsim/conformance/policy_secret_test.go).
- The [trailing-byte test](../../tpmsim/conformance/parameter_end_test.go) covers a valid request for each of the 100 advertised codes. Appending a byte and updating commandSize returns SIZE for those requests. Some encodings change meaning when extended. For example, adding a zero byte to a [short NULL digest ticket](../../tpmsim/conformance/digest_test.go) in PolicyAuthorize makes the decoder read invalid hash metadata and return HASH at parameter 4 (0x4C3). A mismatch between commandSize and the frame length returns COMMAND_SIZE before dispatch. See Part 3 §§5.2 and 5.8, the [policy checks](../../refsim/command_boundaries_test.go) and the [nine-command comparison](../../refsim/parameter_end_test.go).

## Command audit across transitions

[Clear](../../refsim/command_audit_test.go) resets the audit counter to zero and preserves the active digest and selected commands. An [orderly Reset](../../refsim/audit_reset_test.go) preserves the counter and selection and empties the digest. All three engines agree on these two cases. [Protected Hash and list boundary tests](../../refsim/command_audit_test.go) also check the wire bytes used for auditing and the absence of effects after refusing a 255-entry list.

There is a tension in Part 1 v185. The [command audit description](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=234) describes preservation across orderly shutdown. [Table 41](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=258) places the digest in reset-scoped state. We follow Table 41 and the observed Reset result. In-place Restart and Resume retain the digest. A host image excludes live sessions and the active log.

## NV state and saved images

Both profiles reject WRITTEN, READLOCKED and WRITELOCKED in parameter 2 of NV_DefineSpace. The TPM sets these bits through writes and lock commands. [Restore](../../tpmsim/state_image.go) returns `ErrState` if an image's internal written flag disagrees with its public WRITTEN bit.

[The lifetime tests](../../tpmsim/nv_lifetime_test.go) cover an owner index created at the former handle of a provisioned endorsement key (EK) certificate. Clear removes the replacement, even after save and reopen. Images now record how each area was created. For older v2–v4 images without this field, restore checks the handle, certificate template and original certificate bytes while preserving the public Name. An exact copy at the same handle is indistinguishable from the original in those older images.

## NV handle visibility

[The handle comparison](../../refsim/nv_visibility_test.go) defines an owner index, disables the owner hierarchy, then re-enables it using platform authority. All three engines list the handle and keep the count stable throughout. While disabled, NV_ReadPublic returns HANDLE at handle 1. It succeeds before and after. The simulator used to filter out disabled indices. The fix separates [listing defined indices](../../tpmsim/capability.go) from [permission to use one](../../tpmsim/resources.go), following [Part 3 §30.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=334).

## Differences by command

The tables account for all 13 commands marked **Different** in the [evidence table](parity.md). The baseline uses go-tpm-tools v0.4.11 and swtpm 0.10.2 with libtpms 0.10.3. A passing test here means the observed branch matches its expectation. Recheck a changed build before revising the expectation.

| Original command(s) | Classification | Evidence and decision |
|---|---|---|
| PCR_Read, PCR_Extend, PCR_Event, PCR_Reset | Platform counter policy | [Digest bytes agree](../../refsim/pcr_state_test.go). tpmsim and Microsoft start at 21 and count PCR 16. swtpm starts at 20 and exempts PCR 16. Keep the profile choice under [Part 1 §14.9](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=96). |
| PolicyTemplate | Reference behavior | Keep the [mutual exclusion rule](#policytemplate-ordering). Only the tested swtpm accepts Template after NameHash. |
| GetCapability | Inventory, framing and a corrected listing defect | [Attribute words](../../refsim/command_attributes_test.go) agree for all 96 platform commands. Microsoft advertises 114 commands and swtpm 110. Retain AUTHSIZE for an [empty authorization area](../../refsim/capability_parameter_end_test.go) under Part 3 §5.5. [NV enumeration](#nv-handle-visibility) now agrees. |
| NV_Write | Corrected platform decoder, enrollment compatibility | [Platform and both references](../../refsim/nv_state_test.go) accept 1,024 bytes and return SIZE at parameter 1 (0x1d5) for 1,025. The refusal preserves the Name. Keep VALUE (0x1c4) for [enrollment](../../refsim/diff_test.go) and for a [smaller configured limit](../../tpmsim/conformance/nv_profile_test.go) within the wire bound. [First partial writes](#first-partial-nv-write) also show an allowed fill difference. |

| Newly compared command | Classification | Evidence and decision |
|---|---|---|
| Sign | Ticket issuer availability | The [disabled issuer test](#ticket-issuers) keeps the endorsement signer available. Only tpmsim refuses the owner ticket while the owner hierarchy is disabled. |
| IncrementalSelfTest | Simulated self-tests | After requesting SHA-256, the simulator has no pending tasks. The reference builds had 13 and 15 respectively. Check the [list shape and completion](../../refsim/platform_controls_test.go), allowing the exact task count to vary. All three lists empty after a full self-test. |
| PCR_Allocate | Required bank and reporting format | Only tpmsim requires SHA-256 to stay allocated. The references accept a pending request to remove it. In a separate [reset case](../../refsim/bank_allocation_test.go), tpmsim omits disabled banks and both references report zero masks. [Part 3 §30.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=335) permits both representations. |
| ECC_Parameters | Supported curves | [P-256 parameters agree](../../refsim/asymmetric_test.go). Keep the platform curve set. Only the references accept P-224. |
| TestParms | Parameter support and a residual refusal-code difference | [Tested RSA sizes](../../refsim/platform_controls_test.go) accepted in bits were 2048/3072/4096 on tpmsim, 1024/2048 on Microsoft and 1024/2048/3072 on swtpm. P-224 follows the curve set above. All reject 1234 bits, with KEY_SIZE (0x1c7) here and VALUE (0x1c4) on the references. Preserve the [existing contract](../../tpmsim/conformance/test_parms_test.go) pending a decision on decoding unsupported sizes. |
| PolicyPhysicalPresence | Platform signal | All three extend the [same policy digest](../../refsim/policy_presence_test.go). At authorization the Microsoft harness asserts presence and reads the value. The simulator and swtpm return TPM_RC_PP on session 1 (0x990). The simulator has no presence switch. |

## Test evidence

The accompanying Go tests use synthetic fixtures. The optional [reference suite](../../refsim/README.md) compares platform behavior with Microsoft and swtpm. Separate Microsoft comparisons cover enrollment with a matched vendor, including command counts, fixed properties, short frames, empty session areas, a vendor command and an oversized write. A separate integration suite compared 32 client sequences with swtpm 0.10.2 and Microsoft via go-tpm-tools v0.4.11. The tests observed 776 exchanges per engine with matching ordered command and response codes. Startup was observed as a refusal on an already started device. The local and reference startup cases above cover successful transitions separately. The external engines are independent test tools and are unnecessary for this module's test suite.

## Ticket issuers

[Hash boundary tests](../../refsim/hash_limits_test.go) read each device's TPM_PT_INPUT_BUFFER. The platform, Microsoft and swtpm report 1,024 bytes. The pinned fwTPM reports 7,168. All accept that many bytes. One extra byte gives SIZE at parameter 1 (0x1D5), a NULL hash algorithm gives HASH at parameter 2 (0x2C3) and lockout gives VALUE at parameter 3 (0x3C4). Enrollment retains VALUE for an unsupported algorithm. Hash, HMAC and sequence chunks share the advertised input bound, independently of larger PQC frames.

[Part 1 §11.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=84) ties ticket use to hierarchy availability. The test creates a restricted endorsement key and disables the **owner** hierarchy that issued its hash-check ticket. All four engines can still compute Hash and issue an owner ticket. Microsoft, swtpm and the pinned fwTPM also accept the earlier ticket in Sign while owner is disabled. The simulator follows §11.5 and returns TICKET at parameter 3 (0x3E0). Re-enabling owner restores use of the original ticket on every engine. The [local tests](../../tpmsim/conformance/ticket_test.go) also cover SignDigest, a split generated prefix and SequenceComplete. These results concern command parameters, independently of access to the key handle.

## Signing and attestation bounds

[Signing comparisons](../../refsim/signing_bounds_test.go) exercise a restricted ECC key. Sign accepts at most 64 bytes in each TPM2B_DIGEST. A 65-byte digest gives SIZE at parameter 1 (0x1D5), and a 65-byte ticket MAC gives SIZE at parameter 3 (0x3D5). Scheme and ticket checks still apply within the wire limit. Quote, Certify, CertifyCreation and NV_Certify accept 66 bytes of qualifying data and return 0x1D5 for 67. Microsoft and swtpm agree. The [pinned fwTPM](fwtpm.md) returns 0x095 for the first parameter and 0x3D5 for the ticket. The tests verify the signatures and the attested bytes at the limit and on retry.

## First partial NV write

[TestFirstPartialNVWrite](../../refsim/hash_limits_test.go) writes `55` at offset zero of a two-byte ordinary, non-orderly NV index. The simulator returned `55 00`. Microsoft, swtpm and the pinned fwTPM returned `55 FF`. [Part 1 §34.2.6.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=248) permits either fill. The test preserves that distinction.
