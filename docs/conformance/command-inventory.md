# Which TPM commands are still missing?

**25 December 2026 · simulator de5932b.** A device with the three extensions enabled advertises **100 of 134** standard command codes assigned in Library v185. The 34 remaining codes include deprecated and specialized operations. The useful next question is which client workflow each one would unlock.

[Implemented commands](../tcg/commands.md) · [Tested behavior](parity.md) · [Differences](README.md#differences-by-command) · [Vendor and state fixtures](../../tpmsim/README.md#test-fixtures)

## How the sets overlap

[TestCommandInventory](../../refsim/command_inventory_test.go) reads `TPM_CAP_COMMANDS` from each running device, preserves the vendor bit and checks the length against `TPM_PT_TOTAL_COMMANDS`. The last three columns use the 100-command device as the baseline.

| Device | Advertised | Shared | Only on this device vs baseline | Only on baseline |
|---|---:|---:|---:|---:|
| tpmsim platform + ML-KEM, ML-DSA and digest commands | 100 | 100 | 0 | 0 |
| tpmsim platform | 96 | 96 | 0 | 4 |
| Microsoft via go-tpm-tools v0.4.11 | 114 | 96 | 17 standard + 1 vendor | 4 |
| swtpm 0.10.2 with libtpms 0.10.3 | 110 | 96 | 14 | 4 |
| [wolfTPM fwTPM v185 build](fwtpm.md#reproduce) | 118 | 100 | 18 | 0 |

The four are VerifyDigestSignature, SignDigest, Encapsulate and Decapsulate (`0x1A5–0x1A8`). ML-DSA-65 adds key support to existing operations. The default enrollment device still advertises 24 commands. An advertised code establishes discoverability. For example, advertising Quote alone tells a client nothing about ML-DSA support or maximum response sizes.

**Counting rule.** Use unique standard numeric assignments in [Part 2 §6.5.2, Table 12, pp. 47–53][p2]. Count HMAC/MAC and HMAC_Start/MAC_Start once per pair. This simulator implements the HMAC forms. Ignore FIRST and LAST, unassigned values and reserved `0x1A2`. Keep Microsoft's `Vendor_TCG_Test` (`0x20000000`, [Part 3 §34.2][p3]) separate. The [v185 errata][tcg] and selected platform profile also matter when implementing a command. The denominator describes the catalog, with no implication that every device must implement every entry.

## What to build first

1. **PolicyCapability** gives a vendor fixture a practical second use. A client can test an on-device assertion about the reported manufacturer or firmware. The verifier checks the pinned EK trust independently. Two devices can make the same property assertion and have different issuers.
2. **PolicyParameters** lets the same approval constrain a command and its parameters across objects. This needs checks both when building a policy and when using it. Keep it a separate change.
3. **PCR authorization** is the most useful paired change shared by all three peers for measured boot. First identify a profile with eligible registers and groups. Then implement the policy and value commands together with enforcement and reset behavior.

For an existing application blocked by CreateLoaded, prioritize a compatibility case for that application. For a new flow, exercise Create followed by Load first. Table 12 marks CreateLoaded deprecated.

## Missing codes in Part 3 order

The § column follows [Part 3][p3]. M = Microsoft, S = swtpm, W = wolfTPM. A dash means none of these builds advertised the code. Eight codes are shared by all three, six by M and S, three by M alone and ten by W alone. Seven have no peer here. **Next** indicates the proposed work above. **Demand** needs a consumer, **model** needs a device behavior decision, and **hold** has a specific blocker or little current value. The change size is an architectural estimate.

| Hex code | § | Command | Peers | Priority and size | Use, ownership and first evidence |
|---|---|---|---|---|---|
| 191 | 12.9 | CreateLoaded | MSW | Demand · medium | Single-call creation and loading. Share template checks and slot publication. Test object-memory refusal and retry. Deprecated. |
| 152 | 13.2 | Rewrap | MSW | Demand · high | Transfer a duplicated child between parents. Require a migration template and verify import and use on the destination. |
| 18D | 14.7 | ZGen_2Phase | MS | Demand · high | Two-phase key agreement. Check provider support and one-use counters with EC_Ephemeral. |
| 199 | 14.8 | ECC_Encrypt | — | Hold · high | ECC encryption needs a scheme, independent vectors and a peer. |
| 19A | 14.9 | ECC_Decrypt | — | Hold · high | Pair with ECC_Encrypt and verify interoperable decryption and exact error mapping. |
| 164 | 15.2 | EncryptDecrypt | MSW | Demand · medium | Deprecated wire order. Consider only after EncryptDecrypt2 with a legacy caller. |
| 193 | 15.3 | EncryptDecrypt2 | MSW | Demand · high | Symmetric key objects, modes, IV chaining and parameter protection. Verify round trips and continuation IVs. |
| 1AA | 17.5 | SignSequenceStart | W | Hold · high | Bind the key and context to a sequence. Requires [P6][p6]. |
| 1A9 | 17.6 | VerifySequenceStart | W | Hold · high | Public-only verification with bounded resumable state. Requires P6. |
| 197 | 18.8 | CertifyX509 | MS | Demand · high | Deprecated. Requires a specific certificate consumer and independent validation of the assembled certificate. |
| 18B | 19.2 | Commit | MS | Demand · high | Anonymous-attestation schemes need provider support, state ownership and counter lifecycle tests. |
| 18E | 19.3 | EC_Ephemeral | MS | Demand · high | Share counter lifetime with its consumers. Test reset and single use. |
| 1A3 | 20.3 | VerifySequenceComplete | W | Hold · high | P6 needs bounded verification, ticket checks and context restore. |
| 1A4 | 20.6 | SignSequenceComplete | W | Hold · high | P6 needs final authorization, output-size checks and retry without losing sequence state. |
| 12C | 22.6 | PCR_SetAuthPolicy | MSW | Next · high | Policy-controlled PCR groups. Check eligibility, extend/reset and persistence. |
| 183 | 22.7 | PCR_SetAuthValue | MSW | Next · high | Credential-controlled PCR groups. Test independent groups and startup transitions. |
| 19B | 23.23 | PolicyCapability | W | Next · medium | Immediate assertion over one capability property. Compare trial and real digests and a refusal on the same session. |
| 19C | 23.24 | PolicyParameters | W | Next · high | Bind use to command parameters. Check exclusivity, context restore and changed inputs. |
| 1A1 | 23.25 | PolicyTransportSPDM | — | Hold · high | Needs an authenticated SPDM transport and session evidence. |
| 125 | 24.4 | ChangePPS | MSW | Model · high | Rotate platform identity. Account for dependent objects, tickets and saved contexts after reopen. |
| 124 | 24.5 | ChangeEPS | MSW | Model · high | Rotate endorsement identity. Exercise stale EK certificates and reprovisioning explicitly. |
| 1A0 | 24.9 | ReadOnlyControl | W | Model · high | Define write admission across commands and transitions. Check refusal before effects. |
| 12D | 26.2 | PP_Commands | MS | Model · high | Configure physical-presence requirements. First model the platform signal and test its absence and assertion. |
| 13F | 26.3 | SetAlgorithmSet | MS | Model · high | Define a vendor algorithm set and how capability and object availability change together. |
| 12F | 27.2 | FieldUpgradeStart | — | Hold · high | Needs an update authority and firmware model. |
| 141 | 27.3 | FieldUpgradeData | — | Hold · high | Requires update state, chunk ordering and interrupted upgrade tests. |
| 179 | 27.4 | FirmwareRead | — | Hold · high | Requires a readable firmware image and end-of-image semantics. |
| 19F | 30.4 | SetCapability | W | Model · high | Identify a writable configuration item and check its authorization, reporting and persistence. |
| 19D | 31.17 | NV_DefineSpace2 | W | Demand · high | Extended NV public areas need a supported index kind, Name and image representation. |
| 19E | 31.18 | NV_ReadPublic2 | W | Demand · medium | Check the new public encoding and stable Names against existing indices before new types. |
| 194 | 32.2 | AC_GetCapability | M | Hold · high | Deprecated attached-component discovery requires a component model. |
| 195 | 32.3 | AC_Send | M | Hold · high | Deprecated transfer needs a component endpoint and authorization semantics. |
| 196 | 32.4 | Policy_AC_SendSelect | M | Hold · medium | Deprecated policy has no local transfer consumer. |
| 198 | 33.2 | ACT_SetTimeout | — | Model · high | Add authenticated countdown timers only with a clock, startup rules and observable expiration. |

## First acceptance case

For PolicyCapability, use a test vendor with a four-byte manufacturer. Read `TPM_PT_MANUFACTURER` via GetCapability. In a separate policy session, compare the value at offset four of the tagged property. Read its digest, check a mismatch leaves the previous digest intact and retry. Test trial behavior, missing properties including NEQ, disallowed selectors and operand bounds separately. Compare the actual exchanges on W before documenting behavioral parity.

Use [capability lookup](../../tpmsim/capability.go) for the returned property and [comparison operations](../../tpmsim/internal/policy/compare.go) for the relation. Keep the specific lookup, trial decision, error mapping and digest commit visible in the command. Do not silently substitute the next property returned by a range query. Follow the [command guide](../tcg/working-guide.md) for registry, tests and viewer references.

## Reproduce the inventory

From the repository root with [swtpm installed](../../refsim/README.md) and `TPMSIM_FWTPM` set to the [pinned executable](fwtpm.md#reproduce), run

```sh
TPMSIM_SWTPM=1 GOWORK=off CGO_ENABLED=1 go -C refsim test -count=1 -v -run '^TestCommandInventory$' .
```

With both variables unset the test still compares the two local profiles and Microsoft. The test requires every standard v185 code to occur exactly once across the live device and the missing codes table. It compares the peer markers and the expected local-only codes with each enabled device. If a set changes, check the build versions, update the affected rows and refresh the summary counts. Confirm command behavior independently before updating [parity evidence](parity.md).

[p6]: streaming.md
[tcg]: https://trustedcomputinggroup.org/resource/tpm-library-specification/
[p2]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=47
[p3]: https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf
