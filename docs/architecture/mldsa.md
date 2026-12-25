# ML-DSA-65 attestation

**For developers verifying TPM measurements with ML-DSA-65 signatures.** A quote is a signed report about selected measurement registers (PCRs). The verifier sends a fresh challenge so it can tell whether the report belongs to this request.

Run the example from the repository root.

```sh
CGO_ENABLED=0 go -C tpmsim run ../examples/mldsa/main.go
```

The example enrolls an attestation key (AK) and verifies a quote for PCR 7. The H-27 endorsement key (EK) uses ML-KEM to recover a secret tied to the AK. The AK uses ML-DSA to sign the report. The verifier checks the signature, challenge and measurements.

## Choosing a device

Call `tpmsim.NewBuilder().WithMLDSA().Open()` for signing. Add `WithMLKEM()` to use the H-27 enrollment flow shown above. The bits below are the positions in the parameter-set capability reported by the device.

| Builder before Open | Commands | Default EK certificates | ML parameter bits | Image |
|---|---:|---|---|---|
| `WithMLDSA()` | 98 | RSA and ECC | 4 | v7 |
| `WithMLKEM()` | 100 | RSA, ECC and H-27 | 1 | v6 |
| `WithMLDSA().WithMLKEM()` | 100 | RSA, ECC and H-27 | 1 and 4 | v7 |

The options work in either order. The platform reports revision 185 by default and uses 64-byte hierarchy material and Name-based creation hashes. Only ML-KEM adds commands. With the same test seed, enabling ML-DSA preserves the H-27 key. A signing-only device has its own seed domain.

Reopen a trusted [image](../../tpmsim/state_image.go) with the same key families. Version 7 records them even without persistent keys. A stored PCR group policy selects version 8 and also requires matching group membership. A mismatch returns `ErrState`. Images v2–v6 keep their original selection rules.

## Follow one quote

The AK Name identifies the public key together with its attributes and policy. Binding the enrollment secret to that Name lets the verifier check which key the device enrolled.

```text
CreatePrimary ── public area ──► verifier checks the template and computes the AK Name
                                          │
H-27 EK certificate ──► match EK ──► wrap a secret for that Name
                                          │
ActivateCredential ◄── credential + encrypted seed
       │
       └── recovered secret ──► compare with challenge

fresh nonce + bank selection ──► Quote
                                  ├── hash selected PCR values using AK nameAlg
                                  ├── marshal TPMS_ATTEST with nonce, signer and digest
                                  └── sign the statement with ML-DSA-65
                                         │
verifier ◄── exact statement + 3,309-byte signature
```

1. **Create the key.** Pass `mldsa65.Template().TPM2B()` as the public template to go-tpm. The [public codec](../../tpmsim/mldsa65/public.go) implements selector `0x00A1`, set 2 and `allowExternalMu = NO`. Use `mldsa65.Parse` to read the result. The public key occupies 1,952 bytes. The AK Name covers the entire marshalled public area including the attributes and policy.
2. **Prove enrollment.** Verify the issuer and the EK's public key, then use a random secret bound to the AK Name. The [H-27 policy](../../tpmsim/mlkem768/policy.go) uses a SHA-384 policy session. H-27 also permits user authorization. An unsatisfied policy session fails even when a separate password session would be allowed.
3. **Request evidence.** [Quote](../../tpmsim/mldsa65/attest.go) accepts a named handle, an optional go-tpm authorization session, the challenge and PCR selection. The example uses an empty password on a local test device. Protected sessions can encrypt the first TPM2B in either direction. The [session adapter](../../tpmsim/internal/client/single.go) delegates authorization, validation and encryption to go-tpm.
4. **Verify the statement.** [Attestation](../../tpmsim/attest.go) uses the AK Name algorithm for the digest of selected PCR values. For the default template and SHA-256 PCR 7, the digest is SHA-384 of the 32-byte PCR value. [Signing](../../tpmsim/sign.go) passes the original TPMS_ATTEST bytes to Go with an empty context. Exclude the outer size prefix. `Public.Verify` checks the signature. Independently validate the enrolled key, Qualified Name, nonce, statement type, PCR selection and expected measurements. The example expects an untouched device.

## What else works

The same signer handles Certify, CertifyCreation, GetTime, GetSessionAuditDigest, GetCommandAuditDigest and both NV_Certify forms. The pinned go-tpm union lacks this signature type. Use `ParseAttestation` on the response parameters after session validation and decryption. Quote has a high-level helper. [Command tests](../../tpmsim/mldsa_test.go) show the other wire exchanges.

**If `NV_Certify` returns `0x3D5`**, the signature and session data may leave too little room for the selected bytes. A 1,024-byte selection exceeds this device’s 4,096-byte response limit. Use a smaller range, or set size and offset to zero to certify the entire index by digest. The [troubleshooting guide](../conformance/mldsa-diagnostics.md) shows the measured limits for each session type.

[Key generation](../../tpmsim/mldsa.go) and [seed storage](../../tpmsim/ml_object.go) support primaries, wrapped children, authorization changes, context reload and persistent keys. Restore regenerates the key from the 32-byte seed and compares its public bytes. External public keys support public reads and contexts. Use the client verifier to check signatures. A loaded public key cannot sign.

## Limits and evidence

The Go signing API can resume a saved hash. Its verifier still needs the original message. This simulator supports bounded TPM-generated attestations and does not retain arbitrary messages for signature sequences.

Unrestricted ML-DSA signing keys, other parameter sets, external μ, HashML-DSA, digest signing and verification with ML-DSA, and sign/verify sequences are unavailable. The test CA remains classical. The implementation uses Go crypto/mldsa. The Go cryptographic module v1.0.0 lacks this provider. Seeded keys are repeatable, signatures are randomized. The provider does not expose a distinct retry-limit error for mapping to TPM_RC_NO_RESULT.

The [enrollment tests](../../tpmsim/conformance/mldsa_test.go) exercise ECC and H-27 endorsement keys, policy refusal, protected quoting, PCR changes and a fresh activation after reopening. [OpenSSL](../../refsim/mldsa_openssl_test.go) verifies a quote and rejects a modified statement. This covers signature interoperability. The [wolfTPM comparison](../conformance/fwtpm.md) exercises the command paths, including a protected retry after a refused scheme.

The relevant clauses are Library v185 Part 1 §46, Part 2 Tables 47, 208, 218 and 230, Part 3 §§18 and 31.16, and errata §§2.3–2.8.

## Sources

[Go crypto/mldsa](https://pkg.go.dev/crypto/mldsa) · [v185 errata](https://cdn.trustedcomputinggroup.org/production/Eratta_Trusted_Platform_Module_2_0_Library_Version_185_pub_17260f83c0.pdf)
