# ML-DSA-65 attestation diagnostics

[Supported subset](../architecture/mldsa.md) · [Client](../../tpmsim/mldsa65/attest.go) · [Boundary tests](../../tpmsim/conformance/mldsa_nv_test.go) · [Viewer test](../../tpmaudit/mldsa_test.go)

## Reproduce locally

From the repository root, with Go 1.27 and the module dependencies available, run

```sh
export GOWORK=off CGO_ENABLED=0
make test-consumer
go -C tpmsim test ./conformance -count=1 -v -run '^TestMLDSANVCertify' \
    -bench '^BenchmarkMLDSANVCertify$' -benchmem -benchtime=1000x
go -C tpmaudit test . -count=1 -run '^TestMLDSARefusalAndRetry$'
```

The [independent consumer module](../../tools/testdata/consumer_test.go) creates a restricted AK and uses both the command transport and the read/write adapter. Each protected Quote covers SHA-256 PCR 7. The caller verifies the exact statement, signer, fresh challenge, selection and SHA-384 digest, rejects an altered statement and retries with a fresh challenge. The tests use local simulator instances.

## When the NV data will not fit

The test uses a 1,024-byte index with a SHA-256 Name, a 32-byte challenge, a SHA-384 AK Name and a 3,309-byte signature. Both rows use an empty owner password for read access. The protected row uses a fresh SHA-256 HMAC signing session with a 16-byte nonce and AES-128 protection in both directions. The sessions exercise parameter protection with test credentials. They do not model a confidential channel to a remote TPM.

| Signer authorization | Request bytes | Largest selection | Success response bytes | Refused selection | Digest response bytes |
|---|---:|---:|---:|---:|---:|
| Empty password | 84 | 600 | 4,096 | 601 | 3,542 |
| Protected HMAC | 132 | 552 | 4,096 | 553 | 3,590 |

The test measures a one-byte selection, subtracts its fixed overhead from the advertised response limit and verifies the exact fit. The protected response uses 48 more bytes for the nonce and MAC. Different challenge, Name and session lengths change the boundary. The saved AK occupied 2,315 bytes as a complete TPMS_CONTEXT, including a 2,297-byte context blob.

[NV_Certify](../../tpmsim/nv_certify.go) checks authorization, index state and the selected range first. For ML-DSA-65 the signature length is fixed. The handler encodes the empty response fields, adds the statement and signature lengths and checks the capacity left after session overhead. It checks the actual encoding again after signing. The [ordering test](../../tpmsim/mldsa_test.go) uses a signer with unavailable private material. A fitting request reaches the signer, an oversized request returns SIZE and an invalid range still returns NV_RANGE.

One extra byte returns a 10-byte refusal, `0x000003D5` (TPM_RC_SIZE, parameter 3). Reduce the selection if the caller needs the actual bytes. If the caller knows the expected contents, retry with both size and offset zero. The resulting evidence covers the **entire index**. Verify the signature and check the signer, challenge, current index Name and SHA-384 digest against the expected data. Refresh the Name after the first write because the WRITTEN bit changes.

`mldsa65.NVCertify` takes separate signer and read-authority sessions. Configure any parameter protection on the signer. Both response authorizations are checked before the client releases the statement. A second test alters the reader's response MAC and confirms that a fresh two-session retry succeeds at a nonzero offset.

## Finding a failure in the viewer

Locate the AK by its Quote signer lifetime and follow the same object's references into NV_Certify. The viewer test exercises a bad index password (`0x00000AA2`, session 2), an oversized range (parameter 3) and a successful digest retry. It checks the snapshot and trace, audit JSON and rendered supervisor, command, key and register pages for synthetic authorization, nonce and NV data markers.

## Local allocation sample

Go 1.27.0, darwin/arm64, Apple M4 Pro, 1,000 operations per row after eight warm-up calls. Each iteration requests 512 bytes and includes the client, command execution and response parsing. Protected iterations also start a fresh session. The benchmark excludes signature verification and the final trace read.

| Signer | Trace ring | Bytes allocated/op | Allocations/op | Retained records |
|---|---|---:|---:|---:|
| Password | Off | 44,416 | 846 | 0 |
| Password | 8 | 44,416 | 846 | 8 |
| Protected | Off | 70,538 | 1,692 | 0 |
| Protected | 8 | 70,543 | 1,692 | 8 |

Allocation counts describe this run. They are distinct from live heap usage. With tracing enabled the oldest records expired. With tracing off the read returned `inspect.ErrDisabled`.
