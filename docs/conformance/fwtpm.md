# Comparing tpmsim with wolfTPM fwTPM

**For maintainers reproducing a TPM Library v185 comparison.** This guide uses wolfTPM’s software TPM as a second implementation. The tests cover post-quantum enrollment and attestation, digest signing, policy assertions and request limits. The results apply to the software builds listed here.

If you already have the server binary, run `TPMSIM_FWTPM=/path/to/fwtpm_server make test-fwtpm` from the repository root. To interpret a result, go to [Observations](#observations). A passing run includes known differences in error codes.

## Reproduce

Tested on macOS arm64 with Apple clang 17.0.0, GNU Autoconf 2.73, Automake, GNU Libtool and Go 1.27.0. Run in a shell from the repository root. The build needs a C compiler, Autoconf, Automake, Libtool, make, curl and tar. These pins build a standalone executable under a disposable directory. Neither Go library links wolfSSL or wolfTPM.

```sh
set -eu
work=$(mktemp -d)
prefix="$work/local"
(
  cd "$work"
  curl -fsSL https://codeload.github.com/wolfSSL/wolfssl/tar.gz/999ef5b475cbf7eeccdcf0192e837d57263c73b2 -o wolfssl.tgz
  curl -fsSL https://codeload.github.com/wolfSSL/wolfTPM/tar.gz/49b4e570fcb69bdb774c70e5747e694cb22409d2 -o wolfTPM.tgz
  mkdir wolfssl wolfTPM
  tar -xzf wolfssl.tgz -C wolfssl --strip-components=1
  tar -xzf wolfTPM.tgz -C wolfTPM --strip-components=1
  cd wolfssl
  ./autogen.sh
  ./configure --prefix="$prefix" --enable-wolftpm --enable-mldsa --enable-mlkem \
    --enable-tls-mlkem-standalone --enable-harden --enable-keygen --enable-certgen \
    --disable-shared --disable-examples --disable-crypttests
  make -j5
  make install
  cd ../wolfTPM
  ./autogen.sh
  ./configure --prefix="$prefix" --with-wolfcrypt="$prefix" --enable-fwtpm \
    --enable-v185 --disable-shared
  make -j5 src/fwtpm/fwtpm_server
)
export TPMSIM_FWTPM="$work/wolfTPM/src/fwtpm/fwtpm_server"
GOWORK=off make test-fwtpm
```

Each cross-engine direction creates and releases its own recipient key and loaded public key. To reproduce a single direction with the same environment, run `GOWORK=off go -C refsim test -count=1 -v -run '^TestFWTPM$/^tpmsim-to-wolfTPM$' .` or change the subtest to `wolfTPM-to-tpmsim`.

The test starts the supplied binary in a private temporary directory with distinct ephemeral command and platform ports. The pinned server binds loopback and accepts raw TPM frames on its command socket. Each test terminates its own child process. The target requires a working executable. Ordinary Go tests skip this comparison when the variable is absent.

## Observations

The [comparison](../../refsim/fwtpm_test.go) sends TPM commands to a fresh tpmsim instance with `WithMLKEM().WithMLDSA()` and to wolfTPM's fwTPM. Each creates its own keys and sessions. The [cross-engine exchange](../../refsim/fwtpm_pqc_test.go) moves only public keys and ciphertext between engines and compares the resulting secrets in memory. The harness checks attestation signatures using Go's ML-DSA verifier outside both engines. Hardware and manufacturer-issued certificates are outside these tests.

The same target starts a separate pair of devices for [SignDigest, VerifyDigestSignature and PolicyAuthorize](../architecture/digest.md#evidence). [TestFWTPMBoundaries](../../refsim/hash_limits_test.go) also checks the advertised Hash limit, ticket use with a disabled issuer, the first partial NV write and [signing and attestation bounds](README.md#signing-and-attestation-bounds). See [outcomes and classification](README.md#ticket-issuers). The inventories below describe the PQC comparison.

[TestFWTPMParameterEnd](../../refsim/parameter_end_test.go) appends one byte and updates the header length on GetCapability, StartAuthSession, LoadExternal, PolicyAuthorize, FlushContext, Create, Load, Unseal and EvictControl. The pinned fwTPM accepts all nine. tpmsim, Microsoft and swtpm return SIZE (0x095) and accept the original requests on retry. The comparison checks the policy digest, recovered data and persisted Name. It executes each successful operation only once.

The policy comparison checks both trial and real sessions. Each device produces the expected digest for its own manufacturer value, then for a restriction to PCR_Reset. A failed comparison leaves the policy usable for a corrected request.

The verbose test logs the algorithm and command inventories. Both revisions read 185. The devices report 100 and 118 commands respectively. PQ parameter masks are `0x12` and `0x3f`. ML-KEM algorithm flags differ (`0x009` vs `0x209`). Library v185 Part 2 §8.2 deprecates those flag bits. The test checks algorithm IDs, parameter masks, command availability, TestParms and the actual templates.

| Check | tpmsim | wolfTPM fwTPM | Follow-up |
|---|---|---|---|
| Command / response limits, bytes | 4,096 / 4,096 | 8,192 / 8,192 | NV index limits are 8,500 and 2,048 respectively |
| TestParms, CreatePrimary and ReadPublic for restricted ML-DSA-65, unrestricted ML-KEM-768 and H-27 | Pass | Pass | Recompute SHA-384 Name and Qualified Name from each primary and its hierarchy |
| Quote SHA-256 PCR 7, extend, quote again | Pass | Pass | Fresh nonces, exact selection and SHA-384 digest of the independently read PCR checked |
| Quote with ECDSA on the ML-DSA key | `0x2d2` | `0x092` | Retry with HMAC-SHA-256 and AES-128-CFB parameter protection passes on both |
| LoadExternal, Encapsulate, peer Decapsulate | Pass | Pass | Both directions preserve the Name and agree on the shared secret |
| H-27 certificate index `0x01c00062` NV_ReadPublic | Present | `0x18b` | H-27 key operations still run on both. [Local issuance tests](../../tpmsim/conformance/mlkem_ek_test.go) separately check the certificate |
| Decapsulate with the restricted H-27 key | `0x182` | `0x082` | Both retain the key for activation |
| ActivateCredential bound to the wrong Name | `0x1df` | `0x09f` | Fresh credential for the AK Name recovers the challenge on both with password and H-27 policy authorizations |
| NV_Certify 512 bytes with two passwords and 32-byte nonce | Pass | Pass | Verify index Name, offset, data and signature |
| Select the advertised NV buffer maximum | 1,024 bytes, `0x3d5` | 768 bytes, pass | The signed response exceeds the local response limit even though the NV selection fits the buffer |
| Select maximum + 1 within index, then maximum + 2 past end | `0x3c4`, `0x146` | `0x3c4`, `0x146` | Digest certification succeeds on both. Recompute SHA-384 over the entire index |

For the first three format-one disagreements the low-order reason matches. The local codes identify the scheme parameter, key handle and credentialBlob parameter respectively. The peer omits those selectors. The test checks the full codes, including selectors defined in Part 2 Table 15. The TCG reference tree inspected reports revision 184 and lacks the ML-KEM and ML-DSA command path. No PQC result is attributed to it.

## Sources

[VendorInfo.c](https://github.com/TrustedComputingGroup/TPM/blob/7d540c0251910df2708f504cbeadfc3113f893c8/TPMCmd/Platform/src/VendorInfo.c) · [fwtpm_io.c](https://github.com/wolfSSL/wolfTPM/blob/49b4e570fcb69bdb774c70e5747e694cb22409d2/src/fwtpm/fwtpm_io.c) · [wolfTPM example](https://github.com/wolfSSL/wolfTPM/blob/49b4e570fcb69bdb774c70e5747e694cb22409d2/examples/pqc/README.md)
