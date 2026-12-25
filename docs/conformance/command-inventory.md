# TPM command coverage

**For developers checking whether tpmsim can run a client workflow.** Look up the commands your client sends in the [missing command list](#the-30-commands-absent-from-tpmsim). For example, `CreateLoaded` is missing, while the separate `Create` and `Load` commands are available.

With all options enabled, tpmsim advertises **104 of 134** standard commands in TPM 2.0 Library v185. The default enrollment profile has 24. The platform profile has 98. Each option below adds two commands to the platform profile.

| Builder option | Commands |
|---|---|
| `WithPolicyExtensions()` | PolicyCapability, PolicyParameters |
| `WithDigestCommands()` | VerifyDigestSignature, SignDigest |
| `WithMLKEM()` | Encapsulate, Decapsulate |

`WithMLDSA()` adds a key type to existing commands. Two devices can both advertise Quote and still support different signing algorithms.

## Measured overlap

Each row compares a device with the 104-command simulator. The Microsoft count includes one vendor command. Both Microsoft and swtpm lack the six optional commands above.

| Device | Advertised | Shared | Device only | Simulator only |
|---|---:|---:|---:|---:|
| Microsoft via go-tpm-tools v0.4.11 | 114 | 98 | 15 standard + 1 vendor | 6 |
| swtpm 0.10.2 with libtpms 0.10.3 | 110 | 98 | 12 | 6 |
| wolfTPM fwTPM v185 | 118 | 104 | 14 | 0 |

## The 30 commands absent from tpmsim

**M** Microsoft · **S** swtpm · **W** wolfTPM · **—** none of these builds. Codes are hexadecimal. Sections follow Part 3 of the specification.

| Hex code | Section | Command | Peers |
|---|---|---|---|
| 191 | 12.9 | CreateLoaded | MSW |
| 152 | 13.2 | Rewrap | MSW |
| 18D | 14.7 | ZGen_2Phase | MS |
| 199 | 14.8 | ECC_Encrypt | — |
| 19A | 14.9 | ECC_Decrypt | — |
| 164 | 15.2 | EncryptDecrypt | MSW |
| 193 | 15.3 | EncryptDecrypt2 | MSW |
| 1AA | 17.5 | SignSequenceStart | W |
| 1A9 | 17.6 | VerifySequenceStart | W |
| 197 | 18.8 | CertifyX509 | MS |
| 18B | 19.2 | Commit | MS |
| 18E | 19.3 | EC_Ephemeral | MS |
| 1A3 | 20.3 | VerifySequenceComplete | W |
| 1A4 | 20.6 | SignSequenceComplete | W |
| 1A1 | 23.25 | PolicyTransportSPDM | — |
| 125 | 24.4 | ChangePPS | MSW |
| 124 | 24.5 | ChangeEPS | MSW |
| 1A0 | 24.9 | ReadOnlyControl | W |
| 12D | 26.2 | PP_Commands | MS |
| 13F | 26.3 | SetAlgorithmSet | MS |
| 12F | 27.2 | FieldUpgradeStart | — |
| 141 | 27.3 | FieldUpgradeData | — |
| 179 | 27.4 | FirmwareRead | — |
| 19F | 30.4 | SetCapability | W |
| 19D | 31.17 | NV_DefineSpace2 | W |
| 19E | 31.18 | NV_ReadPublic2 | W |
| 194 | 32.2 | AC_GetCapability | M |
| 195 | 32.3 | AC_Send | M |
| 196 | 32.4 | Policy_AC_SendSelect | M |
| 198 | 33.2 | ACT_SetTimeout | — |

## How to verify

Run `go -C refsim test -count=1 -v -run '^TestCommandInventory$' .` from the repository root. The test reads the command list with `GetCapability`, checks the advertised total and compares every code with the table. Microsoft runs by default. Set `TPMSIM_SWTPM=1` or `TPMSIM_FWTPM=/path/to/server` to include a local peer.

[Peer setup](../../refsim/README.md) · [Implemented commands](../tcg/commands.md) · [Behavior by command](parity.md)
