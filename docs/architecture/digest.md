# Fixed-scheme digest commands

Choose `tpmsim.NewBuilder().WithDigestCommands().Open()` for a v185 client that already has a digest or needs a verification ticket that identifies the signing hash. This enables the 96 platform commands and two additional commands. Combine with `WithMLKEM()` for 100. Adding `WithMLDSA()` changes which keys the device supports without adding any commands.

The switch sets a default revision of 185. It leaves the key families, primary derivation, NV limits, creation encoding and image version alone. [Compatibility tests](../../tpmsim/conformance/device_profile_test.go) check the same seeded ECC Name and creation data on reopen. Reopen with this switch if the saved command audit selection includes either new command. The device checks that each audited command is available.

## One approval

The [client package](../../tpmsim/digest/digest.go) supplies the v185 fields alongside go-tpm handles, sessions and signature structures. The [complete policy example](../../tpmsim/conformance/digest_test.go) deliberately chooses a SHA-256 Name with ECDSA/SHA-384. Follow the [handlers](../../tpmsim/digest.go) in [Library Part 3 §§20.4, 20.7 and 23.16](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=180).

1. Read the current policy digest. Append the policy reference. Compute the digest with the **signing scheme hash**. For a restricted key, use Hash or SequenceComplete on this TPM and keep the returned hash-check ticket. A generated-value prefix suppresses that ticket.
2. Call `digest.Sign`. SignDigest authorizes the key. It checks the fixed scheme, empty context, digest size and hash-check ticket before signing. An unrestricted key accepts a nil ticket. The command signs the supplied digest directly. The first parameter is the empty context, so TPM first-parameter encryption cannot hide the digest.
3. Call `digest.Verify`. VerifyDigestSignature also accepts a public-only key. It checks that both the signature algorithm and hash agree with the key. A non-NULL TPM_ST_DIGEST_VERIFIED ticket carries the signing hash and an HMAC from the key hierarchy. A NULL ticket grants no policy authority.
4. Call `ticket.Authorize` on the issuing TPM. [PolicyAuthorize](../../tpmsim/external.go) checks the current policy and recomputes the signed digest with the ticket hash. The hierarchy HMAC covers the tag, digest, signing key Name and hash identifier in that order. Only after these checks does a real policy session replace its policy digest. A trial session checks structure and computes the resulting policy without authenticating it.

[Part 2 §§10.6.4–10.6.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=145) defines the ticket layout. Legacy VerifySignature tickets have no hash metadata. For those tickets PolicyAuthorize still uses the Name algorithm. Hash-check tickets use the simulator's existing [device-local encoding](../../tpmsim/tickets.go) for both signing commands. Keep all tickets on the issuing device.

## Reading a ticket

[Part 2 §10.6.5](https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-2-Structures_Version-185_pub.pdf#page=146) describes a NULL tuple alongside tag-selected metadata. The simulator emits the short form seen on the [pinned peer](../conformance/fwtpm.md). The client and PolicyAuthorize read both NULL encodings, with exactly one ticket at the end of the parameter area.

| Encoding after the digest ticket tag | Client view | Real policy |
|---|---|---|
| NULL hierarchy, empty TPM2B (8 bytes including tag) | `Ticket.Hash == 0` means the field was absent | Refused |
| NULL hierarchy, hash, empty TPM2B (10 bytes including tag) | Retains the received hash for earlier callers | Refused |
| Issuing hierarchy, hash, nonempty TPM2B | Hash must match the signature | Requires an enabled issuer, matching policy and valid ticket |

`Ticket.Authorize` preserves the received encoding. A caller that needs the algorithm for a short NULL ticket can read it from the signature. The [client tests](../../tpmsim/digest/digest_test.go) check the exact bytes, inconsistent Go signature unions and malformed replies. Trial sessions still parse the fields before computing a policy.

The client checks the [Part 2 selectors](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=122) in Tables 59 and 77. It can forward a peer's firmware- or SVN-limited hierarchy and fixed-output hash. This device implements the four base hierarchies and its own [hash registry](../../tpmsim/internal/alg/hash.go). The [client tests](../../tpmsim/digest/digest_test.go) use synthetic replies to exercise selectors beyond the device profile.

## Where the decisions live

- [Hash and Sign](../../tpmsim/attest.go) and [SequenceComplete](../../tpmsim/sequences.go) keep their command-specific parameter order. Sign can select a scheme. [SignDigest](../../tpmsim/digest.go) requires one fixed by the key. Both check restricted signing tickets against their issuer, which can differ from the key hierarchy.
- [Ticket verification](../../tpmsim/tickets.go) checks the current hierarchy state and uses the device proof for that hierarchy. Legacy verified tickets use the Name algorithm. Digest tickets bind the signing hash. Disabling an issuer prevents use until it is enabled again. See the [peer difference](../conformance/README.md#ticket-issuers).
- [PolicyAuthorize](../../tpmsim/external.go) owns the trial decision, refusal code and policy update. [PolicySigned, PolicySecret, PolicyTicket and PolicyAuthorize](../../tpmsim/session_cmds.go) use the same two-hash update. PolicyAuthorize starts from zero.
- [Proof selection](../../tpmsim/tickets.go) belongs to the device. Each creation, verification or hash-check MAC receives only the chosen proof and its inputs. Timed authorization tickets also need the epoch and sometimes the reset count. [Saved contexts](../../tpmsim/context_blob.go) share the persistent proof lookup and keep their own epoch binding.
- A NULL ticket carries an empty MAC. Creation and policy tickets issued under the NULL hierarchy can carry a MAC. Their [proof](../../tpmsim/tickets_test.go) survives Restart, Resume and Clear. Reset and opening a saved image each generate a fresh proof. [TestNullHierarchyTicketIssuer](../../tpmsim/conformance/ticket_test.go) checks that another device refuses them. [TestDigestTicketLifetime](../../tpmsim/conformance/ticket_test.go) checks the owner hash-check ticket and endorsement verification ticket after restore. Clear preserves the endorsement primary identity but rotates both proofs. Old tickets then fail, and fresh ones work on the same policy session.

## Evidence

Run `CGO_ENABLED=0 go -C tpmsim test -count=1 -run '^Test(SignDigest|Digest|DeviceProfileCompatibility)' ./conformance`. Local coverage includes RSASSA, RSAPSS and ECDSA, a mismatched scheme or hash, disabled dispatch, malformed sizes, NULL and modified tickets, a public-only signer, a changed reference and recovery on the original policy session. Pure ML-DSA-65 keys refuse both commands with an attributes error on handle one. They remain usable for Quote. External μ, HashML-DSA and signature sequences stay disabled.

The [pinned fwTPM run](../conformance/fwtpm.md) also executes [TestFWTPMDigest](../../refsim/fwtpm_digest_test.go) using a separate digest-enabled device. Both engines create restricted ECDSA P-256 and RSASSA-2048 keys with SHA-256. For both key types, a fresh hash-check ticket succeeds after refusal, Go verifies the signature, and the original digest verifies after a changed digest fails. Both tickets yield the expected policy digest on their issuing engine.

| Observation | tpmsim | wolfTPM fwTPM |
|---|---|---|
| Missing restricted-key ticket | 0x3E0 | 0x0A0 |
| Changed digest at verification | 0x3DB | 0x09B |
| Ticket hierarchy and metadata | Endorsement, SHA-256 | Endorsement, SHA-256 |
| Non-NULL ticket HMAC size | 64 bytes | 32 bytes |
| External ECDSA key in NULL hierarchy | 8-byte ticket | 8-byte ticket |
| Real PolicyAuthorize with NULL ticket | 0x126 (POLICY) | 0x0A0 (TICKET) |
| Trial PolicyAuthorize with NULL ticket | Expected digest | Expected digest |

For a missing ticket and a changed digest, both engines give the same base reason. tpmsim identifies parameter 3 in each case. The peer omits the selector. For a NULL ticket, both leave the real session unchanged but give different reasons. The HMAC length reflects each engine's context integrity hash. PSS and distinct signing and Name hashes have local coverage only.

The [external consumer](../../tools/testdata/consumer_test.go) uses an owner hash-check ticket with an endorsement signer. The [audit test](../../tpmaudit/digest_test.go) follows failed commands through successful retries and checks that command references and error positions survive projection while the message, digest, signature and ticket HMACs stay out of the viewer.
