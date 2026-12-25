# Reference comparisons

**For developers comparing tpmsim with another TPM implementation.** Start with `make test-reference` from the repository root. You need Go 1.27 or newer and a C compiler for Microsoft’s software TPM in go-tpm-tools v0.4.11. Other engines are optional.

| Run | What it compares |
|---|---|
| `make test-reference` | tpmsim and Microsoft, including enrollment, platform commands and command discovery. |
| `make test-swtpm` | The same suite with swtpm on the platform paths. Requires a Unix host and `swtpm` on PATH with TPM 2.0 and `disable-auto-shutdown` support. |
| `TPMSIM_FWTPM=/path/to/server make test-fwtpm` | Selected v185 policy, attestation, key exchange, digest signing and boundary cases with wolfTPM fwTPM. |

The tests use temporary state directories, private Unix sockets for swtpm and a loopback server for fwTPM. The swtpm baseline is 0.10.2 with libtpms 0.10.3.

## Run one comparison

```sh
go -C refsim test -count=1 -v -run '^TestCommandInventory$' .
TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run '^TestPCRGroupCommands$' .
```

The first reads the command list and checks every missing code. The second asks which measurement registers (PCRs) share authorization. Microsoft and tpmsim report registers 20–22. This swtpm build reports no eligible registers and rejects both setters.

## Read the result

A passing test can include a documented difference. Each engine must produce its expected result. Devices generate their own keys. The tests compare deterministic bytes where possible and check signatures, recovered credentials and state transitions where values vary. A refusal test also checks which resources the next command can use.

On a complete 1,025-byte write to nonvolatile (NV) storage, Microsoft reports `0x1d5` and the enrollment device reports `0x1c4`. The platform device matches Microsoft. Check the build and profile before changing an expected result.

## Check with OpenSSL

Set `TPMSIM_OPENSSL` to an OpenSSL 3.5 or newer executable. These tests run without the C reference.

```sh
CGO_ENABLED=0 go -C refsim test -v -count=1 mlkem_openssl_test.go
CGO_ENABLED=0 go -C refsim test -v -count=1 mldsa_openssl_test.go
```

The first verifies the H-27 endorsement certificate and exchanges secrets both ways. The second verifies an ML-DSA quote and rejects a modified statement.

[wolfTPM build recipe](../docs/conformance/fwtpm.md#reproduce) · [Coverage](../docs/conformance/command-inventory.md) · [Cases by command](../docs/conformance/parity.md) · [Known differences](../docs/conformance/README.md#differences-by-command)
