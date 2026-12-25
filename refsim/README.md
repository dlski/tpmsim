# Reference comparisons

This optional Go module exercises [tpmsim](../README.md) with the Microsoft software TPM distributed with go-tpm-tools v0.4.11 and optionally swtpm. It requires a working C toolchain. No test opens a physical device. The native dependency stays in this module.

For v185 PQC enrollment and digest ticket comparisons, use the separate [wolfTPM build recipe](../docs/conformance/fwtpm.md) and `make test-fwtpm` from the repository root. The test starts an isolated loopback server and requires `TPMSIM_FWTPM` to point at its executable.

From the `refsim` directory run the following.

```sh
GOWORK=off CGO_ENABLED=1 go test -count=1 -v ./...
```

The [wire comparisons](diff_test.go) use fresh devices. They compare full deterministic responses, selected stable fields or exact return codes. The [flow tests](flows_test.go) exercise signing, Quote, Certify and credential activation. Each engine has its own seeds and keys. Every enabled engine must complete each positive case and recover the original credential bytes. TestDeviceMakeCredential exercises the actual TPM command separately from the two host generators.

The [platform session tests](command_sessions_test.go) run seven request or response protection cases plus a GetRandom control on every enabled engine. They also check the parameter number on a rejected PCR selection and the session-tag error on ContextSave, ContextLoad and FlushContext. The [command matrix](../docs/conformance/parity.md) maps each tested behavior to its primary case.

[Command inventory](../docs/conformance/command-inventory.md) compares advertised command codes with the v185 catalog. Run `go test -count=1 -v -run '^TestCommandInventory$' .` here. Set `TPMSIM_SWTPM=1` and `TPMSIM_FWTPM` to include the optional peers.

## ML-DSA software peer

Set `TPMSIM_OPENSSL` to an OpenSSL 3.5+ executable. Run `CGO_ENABLED=0 go -C refsim test -v -count=1 mldsa_openssl_test.go`. [TestMLDSAOpenSSL](mldsa_openssl_test.go) checks the original quote bytes and a modified statement using the public key from the TPM. It covers signature verification only.

## ML-KEM software peer

Set `TPMSIM_OPENSSL` to an OpenSSL 3.5+ executable. From the repository root, run `CGO_ENABLED=0 go -C refsim test -v -count=1 mlkem_openssl_test.go`. [TestMLKEMOpenSSL](mlkem_openssl_test.go) verifies the H-27 leaf and exchanges secrets in both directions. The Microsoft and swtpm comparisons cover the classical platform command set.

## Stateful comparisons

From the repository root run `make test-reference` for tpmsim and Microsoft. Run `make test-swtpm` to run the [96 command cases](../docs/conformance/parity.md) with both references. Additional enrollment wire scripts compare only with Microsoft. The latter requires a Unix host with `swtpm` on PATH, TPM 2.0 support and the `disable-auto-shutdown` flag. The tested versions were swtpm 0.10.2 and libtpms 0.10.3. The tests use temporary state directories and private Unix sockets. No system daemon or preconfigured state is needed.

For a focused run from the root use the following command.

```sh
GOWORK=off CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run 'LifecycleParity|StateTrajectory|PCRStateWorkflow|DifferentialPolicyState'
```

Microsoft Reset owns both CLEAR commands. The swtpm cases also exercise STATE shutdown with CLEAR and STATE startup on a fresh process. Compare the [expected counters and saved contexts](../docs/conformance/README.md#lifecycle-comparisons) before changing any expectation for another libtpms profile. The simulator and viewer remain independent of native code.

### Authorization and key transfer

| Test | What to inspect |
|---|---|
| [TestApprovedOwnerPolicy](owner_policy_test.go) | A signer approves persistence. Using the approval consumes the policy state. |
| [TestSignedPolicyTicket](signed_policy_test.go) | A fresh session redeems the ticket. A changed ticket leaves its digest untouched. |
| [TestPolicyRestrictions](restrictions_test.go) and [TestNVPolicyDecisions](nv_policy_test.go) | Expected SHA-256 digests, conflicting restrictions, NV operands, approved policy and clock safety. |
| [TestMeasuredUnseal and TestSealedObjectReauthorization](reauth_test.go) | A changed measurement invalidates a policy. A replacement credential applies to the newly loaded instance. |
| [Hierarchy controls and deletion](hierarchy_test.go) and [lockout](lockout_test.go) | Authority changes, reset of ownership, two authorizations for deletion and NV access after administrative recovery. |
| [TestMigrationRoundTrip](migration_test.go) | Three same-engine cases and four cross-engine transfers with swtpm enabled. Only public areas, wrapped duplicates and encrypted seeds cross TPM boundaries. |

Run these cases from the repository root with the following command.

```sh
GOWORK=off CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run 'ApprovedOwner|SignedPolicy|PolicyRestrictions|NVPolicy|Unseal|SealedObject|HierarchyLifecycle|PlatformPolicyDelete|NVAuthorization|Migration'
```

### State and command boundaries

Run the focused cross-engine regressions from the repository root.

```sh
GOWORK=off CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run 'ObjectAuthSize|PasswordNonceSize|PolicyParameterEnd|ProtectedPolicyLockout|PermanentFlags|NVAuthNormalization|NVPasswordPadding|NVReusedEKIndex|VariableNVInventory|NVHandleVisibility|CapabilityParameterEnd|CommandAttributeParity' .
```

The cases compare protected credentials through lockout, permanent bits, padded NV credentials, inventory changes, handle visibility, parameter completion and command metadata. The [scope notes](../docs/conformance/README.md#nv-handle-visibility) explain why handle counts and visible handles can differ.

To check a single engine, run the command below or replace `swtpm` in the test filter with `Microsoft`. Each run must compare all 96 platform command words. The parent test reads the simulator's list before any engine subtest runs.

```sh
GOWORK=off CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run '^TestCommandAttributeParity$/^swtpm$' .
```

### Focused command checks

Use the following filter from the root to exercise the newly compared families, including refusals and follow-up state.

```sh
GOWORK=off CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run '^Test(Asymmetric|BankAllocation|PlatformControls|SignedEvidence|Stream|NVOperations|NVWriteBoundary|NVHandleVisibility|DeviceMakeCredential|FlowAgreement|CreatePrimary|PlatformParameterProtection|ContextCommandsRejectSessions)' .
```

[Asymmetric commands](asymmetric_test.go), [streams](streams_test.go) and [signed evidence](signed_evidence_test.go) check results with host calculations. [NV operations](nv_operations_test.go) check Names, data and read locks. [Bank allocation](bank_allocation_test.go) distinguishes a pending request from its effect on reset. [Clock and self-test cases](platform_controls_test.go) check command semantics. They make no measurements of clock precision, entropy quality or physical diagnostic coverage.

## Known differences

See the [command-by-command decisions](../docs/conformance/README.md#differences-by-command) for the tested profiles. A passing comparison can include an explicitly different result on each device.

The [PolicyTemplate ordering check](../docs/conformance/README.md#policytemplate-ordering) records one difference on the tested swtpm build. Check the installed libtpms version if its result changes.

The [wire script](diff_test.go) uses a matched synthetic vendor for fixed properties. [Comparator tests](properties_test.go) exercise the comparison itself. The reference reports 114 commands, including one vendor command. The enrollment device reports 24 standard commands and no vendor commands. The comparison checks those counts explicitly and compares the remaining properties in order.

| Request | Microsoft reference | tpmsim enrollment |
|---|---|---|
| Complete 1,025-byte NV write | `0x1d5` | `0x1c4` |
| Empty session area on GetCapability | `0x095` | `0x144` |
| Two-byte frame | `0x09a` | `0x142` |
| Vendor command with no parameters | `0x1da` | `0x143` |

The old truncated NV frame remains a separate framing test. If the reference version changes, inspect its advertised inventory and any changed responses before updating expectations. The wider [command directory](../docs/tcg/commands.md) includes the optional platform profile.
