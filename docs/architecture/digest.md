# Fixed-scheme digest commands

Choose `tpmsim.NewBuilder().WithDigestCommands().Open()` for a v185 client that already has a digest or needs a verification ticket that identifies the signing hash. This enables the 96 platform commands and two additional commands. Combine with `WithMLKEM()` for 100. Adding `WithMLDSA()` changes which keys the device supports without adding any commands.

The switch sets a default revision of 185. It leaves the key families, primary derivation, NV limits, creation encoding and image version alone. [Compatibility tests](../../tpmsim/conformance/device_profile_test.go) check the same seeded ECC Name and creation data on reopen. Reopen with this switch if the saved command audit selection includes either new command. The device checks that each audited command is available.

## One approval

The [client package](../../tpmsim/digest/digest.go) supplies the v185 fields alongside go-tpm handles, sessions and signature structures. The [complete policy example](../../tpmsim/conformance/digest_test.go) deliberately chooses a SHA-256 Name with ECDSA/SHA-384. Follow the [handlers](../../tpmsim/digest.go) in [Library Part 3 §§20.4, 20.7 and 23.16](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=180).

1. Read the current policy digest. Append the policy reference. Compute the digest with the **signing scheme hash**. For a restricted key, use Hash or SequenceComplete on this TPM and keep the returned hash-check ticket. A generated-value prefix suppresses that ticket.
2. Call `digest.Sign`. SignDigest authorizes the key. It checks the fixed scheme, empty context, digest size and hash-check ticket before signing. An unrestricted key accepts a nil ticket. The command signs the supplied digest directly. The first parameter is the empty context, so TPM first-parameter encryption cannot hide the digest.
3. Call `digest.Verify`. VerifyDigestSignature also accepts a public-only key. It checks that both the signature algorithm and hash agree with the key. It returns a TPM_ST_DIGEST_VERIFIED ticket with the signing hash in its metadata. A NULL hierarchy produces an empty HMAC and grants no policy authority.
4. Call `ticket.Authorize` on the issuing TPM. [PolicyAuthorize](../../tpmsim/external.go) checks the current policy and recomputes the signed digest with the ticket hash. The hierarchy HMAC covers the tag, digest, signing key Name and hash identifier in that order. Only after these checks does a real policy session replace its policy digest. A trial session checks structure and computes the resulting policy without authenticating it.

[Part 2 §§10.6.4–10.6.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=145) defines the ticket layout. Legacy VerifySignature tickets have no hash metadata. For those tickets PolicyAuthorize still uses the Name algorithm. Hash-check tickets use the simulator's existing [device-local encoding](../../tpmsim/sign.go) for both signing commands. Keep all tickets on the issuing device.

## Evidence

Run `CGO_ENABLED=0 go -C tpmsim test -count=1 -run '^Test(SignDigest|Digest|DeviceProfileCompatibility)' ./conformance`. Local coverage includes RSASSA, RSAPSS and ECDSA, a mismatched scheme or hash, disabled dispatch, malformed sizes, NULL and modified tickets, a public-only signer, a changed reference and recovery on the original policy session. Pure ML-DSA-65 keys refuse both commands with an attributes error on handle one. They remain usable for Quote. External μ, HashML-DSA and signature sequences stay disabled.

The [pinned fwTPM run](../conformance/fwtpm.md) also executes [TestFWTPMDigest](../../refsim/fwtpm_digest_test.go) using a separate digest-enabled device. Both engines create restricted ECDSA P-256 and RSASSA-2048 keys with SHA-256. For both key types, a fresh hash-check ticket succeeds after refusal, Go verifies the signature, and the original digest verifies after a changed digest fails. Both tickets yield the expected policy digest on their issuing engine.

| Observation | tpmsim | wolfTPM fwTPM |
|---|---|---|
| Missing restricted-key ticket | 0x3E0 | 0x0A0 |
| Changed digest at verification | 0x3DB | 0x09B |
| Ticket hierarchy and metadata | Endorsement, SHA-256 | Endorsement, SHA-256 |
| Ticket HMAC size | 64 bytes | 32 bytes |

The two refusal reasons agree. tpmsim identifies parameter 3 in each case. The peer omits the selector. The HMAC length reflects each engine's context integrity hash. This comparison does not establish peer coverage for PSS or for distinct signing and Name hashes.
