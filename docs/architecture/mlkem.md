# ML-KEM-768 on a simulated TPM

**For developers testing a shared secret exchange or device enrollment with ML-KEM-768.** The sender uses a public key to produce a secret and a ciphertext. It sends the ciphertext to the recipient, who recovers the same secret with the private key.

From the repository root, run the two exchanges.

```sh
CGO_ENABLED=0 go -C tpmsim run ../examples/mlkem/main.go
```

The example checks a protected round trip, then verifies an endorsement certificate and activates an attestation key. In your own client, open the device with `tpmsim.NewBuilder().WithMLKEM().Open()`. The simulator uses Go’s `crypto/mlkem`.

## What changes on this device

[The builder](../../tpmsim/builder.go) enables the platform commands and the two operations in [Part 3 §§14.10–14.11](../tcg/commands.md). You can combine it with `Profile`, `Trace` and `With` in either order. The selection applies to one builder. There is no global registration.

The endorsement key (EK) identifies the test device. L-1 and L-2 are the default RSA and ECC endorsement profiles. H-27 adds an ML-KEM endorsement key.

| Device | Commands | Default certificates | Saved state |
|---|---:|---|---|
| Enrollment | 24 | L-1, L-2 | Classical |
| Platform | 98 | L-1, L-2 | Classical |
| Platform with `WithMLKEM()` | 100 | L-1, L-2, H-27 | Version 6 |

A saved PCR group policy selects image v8 for any platform device. Reopen with the same group and key families.

An explicit nonempty `WithEKAlgs` list selects the certificates at manufacture. For example, choose only `tpmsim.EKECCP256` to test ML-KEM operations without provisioning H-27. The new device reports ML-KEM in `TPM_CAP_ALGS` and bit 1 in `TPM_PT_ML_PARAMETER_SETS` (0x131). `TestParms` accepts set 2. A disabled device rejects the new command codes. The extension implements selected v185 behavior with ML-KEM-768 only. The issuer remains classical. Enable [ML-DSA-65](mldsa.md) separately to use an ML-DSA attestation signature.

## Follow the two exchanges

**1. Exchange a secret.** Create an unrestricted decryption key using `mlkem768.Template().TPM2B()`, or load a peer's public key with `LoadExternal`. `Encapsulate` uses only the public key. It returns a fresh 32-byte shared secret followed by a 1,088-byte ciphertext. Send the ciphertext to the private key holder. `Decapsulate` requires USER authorization on an unrestricted decryption key. A public-only key or a restricted EK cannot perform that operation.

The [command helpers](../../tpmsim/mlkem768/commands.go) accept one go-tpm session. Pass the correct Name for HMAC authorization. Both commands return the secret as the first response parameter. Use a salted session with response encryption when it must stay off the wire. The example uses ECC for go-tpm's `Salted` option. [The session test](../../tpmsim/conformance/mlkem_test.go) independently derives an ML-KEM salt and verifies a protected exchange.

**2. Enroll an ECC attestation key.** Read the H-27 certificate from nonvolatile (NV) index `0x01C00062` in chunks. The index capacity is 8,500 bytes on this device. The transfer limit remains at most 1,024 bytes. Verify the issuer signature and compare the certificate key with the primary recreated under the endorsement hierarchy using `EKTemplate`. `MatchesCertificate` compares only the public key and its algorithm identifier. The example trusts the test issuer supplied by its caller.

The attestation key’s Name binds its public key, attributes and policy. The issuer feeds `Public.LabeledKey()` and the attestation key's Name to `tpm2.CreateCredential`. The device authorizes the EK through `PolicySecret(Endorsement)` and `PolicyOR` in a SHA-384 policy session. `ActivateCredential` recovers the challenge for that Name. A different Name fails the integrity check. This exercises the PolicyA branch of PolicyB in EK Credential Profile 2.7 §§5.4.3 and 5.4.6.5.

## Where the implementation lives

Shared types group optional key fields together. `Load` recognizes an ML-KEM public area before a classical decoder tries to interpret it. The encoding and key operations live in the algorithm-specific helpers.

- [Public areas](../../tpmsim/mlkem768/public.go) cross the go-tpm boundary as `TPM2BPublic` bytes. Call `mlkem768.Parse` in place of `Contents` for this type. The pinned go-tpm union lacks ML-KEM. The [simulator decoder](../../tpmsim/public_area.go) keeps the common header and selected union together through generation. The loaded object caches common fields and keeps its complete wire area for the Name, public reads and wrapping.
- [Key operations](../../tpmsim/mlkem.go) keep the decapsulation key separate from signing material. [Create and Load](../../tpmsim/objects.go) share the [storage parent check](../../tpmsim/object.go) for classical and ML-KEM children. A signing key cannot act as their parent. A new transient handle becomes visible only after the response fits. A wrapped child contains the private seed in the simulator's authenticated envelope. [Restore](../../tpmsim/object_image.go) regenerates the key and checks its public bytes. Inspection exposes only the public area.
- [Endorsement provisioning](../../tpmsim/mlkem_ek.go) derives the same primary as the command. [The certificate encoder](../../tpmsim/internal/ekcert/mlkem.go) writes the RFC 9935 public key. The issued leaves list the credential families. [Credential and salt recovery](../../tpmsim/credential.go) uses the 32-byte shared secret specified in Part 2 Table 205 for Part 1 §47.4 equation 67. The text below that equation describes 64 bytes.
- [The resolved profile](../../tpmsim/profile.go) sets separate 4,096-byte command and response limits. Saved contexts must fit both directions, leaving 4,086 bytes after the header. [The response check](../../tpmsim/response.go) counts handles, parameters and session overhead.
- The extension uses 64-byte hierarchy seeds and proofs. Primary derivation is simulator-specific. Creation hashes use the object's Name algorithm. Existing devices retain their original derivation and creation encoding. A profile mismatch on reopen returns `tpmsim.ErrState`. Keep images confidential and use trusted images only.

## Evidence

[Functional tests](../../tpmsim/conformance/mlkem_test.go) cover external keys, refusal codes, authorization, context reload, persistence, activation and quote verification. [Endorsement tests](../../tpmsim/conformance/mlkem_ek_test.go) check certificate substitution, Clear, reset and reopen. [OpenSSL](../../refsim/mlkem_openssl_test.go) checks certificate verification and acts as an independent peer in each direction.

```sh
CGO_ENABLED=0 go -C tpmsim test -count=1 -run MLKEM ./conformance
TPMSIM_OPENSSL=/path/to/openssl CGO_ENABLED=0 go -C refsim test -v -count=1 mlkem_openssl_test.go
```

The [wolfTPM comparison](../conformance/fwtpm.md) exchanges public keys and ciphertext in both directions and records the differences in refusal codes. See the [evidence table](../conformance/parity.md) for what the classical software engines exercise.

## Sources

[EK Credential Profile 2.7](https://cdn.trustedcomputinggroup.org/production/TCG_EK_Credential_Profile_for_TPM_Family_2_0_Level_0_Version_2_7_Pub_cafa3d55b0.pdf) · [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) · [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)
