# Source inventory before implementation

[Execution plan](README.md) · [Work orders](work.md) · [Review](review.md)

This is a fixed planning snapshot. The [live command directory](../../tcg/commands.md) and [evidence table](../../conformance/parity.md) remain authoritative as code moves.

## Device methods

Of 168 direct `*TPM` methods, 47 have a named task to move a decision or separate a local effect from coordination. Keep the remaining 121 receivers this pass. Their bodies may need call-site updates. A task may retain a coordinator where it still joins two owners. Method count is a diagnostic, never an acceptance target.

| Current file | Revisit by task | Keep receiver |
|---|---|---|
| [api.go](../../../tpmsim/api.go) | — | `EKPublic`, `EKCertificate`, `EKCA`, `Events`, `Transport`, `RW` |
| [attest.go](../../../tpmsim/attest.go) | — | `wAttest`, `writeClockInfo`, `writeQuotePCRs`, `signAttestation` |
| [attest_extra.go](../../../tpmsim/attest_extra.go) | — | `attestExtraCommon`, `attestExtraSign` |
| [audit_session.go](../../../tpmsim/audit_session.go) | — | `prepareAudit`, `commitAudit` |
| [authorization.go](../../../tpmsim/authorization.go) | **S** `sessionSlotInRange` | `validateHandleArea`, `objectSlotInRange`, `authorizesDA`, `authorize`, `checkAuthValue`, `policyAvailable`, `commandCPHash`, `cpHandleName` |
| [capability.go](../../../tpmsim/capability.go) | — | `implementsAlgorithm`, `capability`, `capabilityHandles`, `tpmProperties`, `platformProperties` |
| [clear.go](../../../tpmsim/clear.go) | — | `flushOwnership`, `manufacturedIndex` |
| [clock_control.go](../../../tpmsim/clock_control.go) | **T** `adjustElapsed` | — |
| [collateral.go](../../../tpmsim/collateral.go) | — | `IssuerCertificate`, `RevocationList`, `EKFixtures`, `issuerChain` |
| [command_attributes.go](../../../tpmsim/command_attributes.go) | — | `supportsCommand` |
| [context.go](../../../tpmsim/context.go) | — | `restoreContextObject`, `restoreContextSession` |
| [context_blob.go](../../../tpmsim/context_blob.go) | — | `contextCipher`, `wrapContext`, `unwrapContext` |
| [da_parameters.go](../../../tpmsim/da_parameters.go) | **D** `daLimits`, `applyDictionaryAttackParameters` | — |
| [dictionary_attack.go](../../../tpmsim/dictionary_attack.go) | **D** `authFailure`, `tickDA`, `updateLockout` | — |
| [dispatch.go](../../../tpmsim/dispatch.go) | — | `dispatch`, `dispatchFrame`, `handle` |
| [ek.go](../../../tpmsim/ek.go) | — | `newSerial`, `makeEK`, `defineEKCertNV`, `wrongEKCertCached`, `wrongEKCert`, `issueEKCertificate` |
| [external.go](../../../tpmsim/external.go) | — | `verifiedTicket` |
| [fault.go](../../../tpmsim/fault.go) | — | `Inject`, `runFaults`, `logFault`, `applyFault`, `logFaultClock` |
| [hierarchy.go](../../../tpmsim/hierarchy.go) | **H** `clearDisabled`, `hierarchyEnabled`, `hierarchySetEnabled`<br>**O** `hierarchyFlushObjects` | `hierarchyEntity` |
| [inspect.go](../../../tpmsim/inspect.go) | **V** `assignLifetime` | `Snapshot`, `Capture`, `snapshotLocked` |
| [keyed_hash.go](../../../tpmsim/keyed_hash.go) | — | `createHMAC` |
| [lifecycle.go](../../../tpmsim/lifecycle.go) | — | `State`, `Reset`, `Restart`, `hostStart`, `Close` |
| [manufacture.go](../../../tpmsim/manufacture.go) | — | `manufacture`, `deriveSeed` |
| [nv.go](../../../tpmsim/nv.go) | **N** `deleteNV`, `writeNV`, `nvAccess`, `nvPermission` | — |
| [nv_lock.go](../../../tpmsim/nv_lock.go) | **N** `startNV` | — |
| [objects.go](../../../tpmsim/objects.go) | **O** `lookupObject`, `objectAt`, `addObject`, `installTransient`, `freeObjectHandle` | `createChild`, `hierarchySeed`, `newKeyFromTemplate`, `newKeyFromTemplateSeed`, `creationData` |
| [pcr.go](../../../tpmsim/pcr.go) | **P** `bank`, `extendPCRs` | — |
| [persistent.go](../../../tpmsim/persistent.go) | — | `savePersistent`, `restorePersistent` |
| [platform_basic.go](../../../tpmsim/platform_basic.go) | — | `runDiagnostics` |
| [policy_assert.go](../../../tpmsim/policy_assert.go) | — | `checkAssertions` |
| [policy_signed.go](../../../tpmsim/policy_signed.go) | — | `authTicket` |
| [private_area.go](../../../tpmsim/private_area.go) | — | `privateAreaAEAD`, `encodePrivate`, `decodePrivate`, `decodeWrappedPrivate`, `decodeLegacyPrivate` |
| [request.go](../../../tpmsim/request.go) | — | `decodeSessions` |
| [resources.go](../../../tpmsim/resources.go) | — | `checkResource`, `nvEnabled` |
| [response.go](../../../tpmsim/response.go) | — | `responseAuth` |
| [resume.go](../../../tpmsim/resume.go) | — | `resume` |
| [sealed.go](../../../tpmsim/sealed.go) | — | `sealCipher`, `seal`, `wrapSealed`, `sealPrivateArea`, `loadSealed` |
| [sequences.go](../../../tpmsim/sequences.go) | **O** `addSequence`, `sequenceAt`, `flushSequence` | — |
| [session.go](../../../tpmsim/session.go) | **S** `addSession`, `freeSessionHandle` | `hierarchyProof`, `entity` |
| [session_protection.go](../../../tpmsim/session_protection.go) | **C** `extraNonces` | `checkSessionLayout`, `verifyRequest`, `decryptRequest`, `encryptResponse`, `prepareResponseNonces`, `nextSessionNonce` |
| [session_start.go](../../../tpmsim/session_start.go) | — | `sessionSalt` |
| [sign.go](../../../tpmsim/sign.go) | — | `hashCheckTicket`, `creationTicket` |
| [startup.go](../../../tpmsim/startup.go) | — | `start`, `keepsResetState`, `startSeed`, `commitStart`, `advanceClock` |
| [state_file.go](../../../tpmsim/state_file.go) | — | `writeStateFile` |
| [state_image.go](../../../tpmsim/state_image.go) | — | `loadImage`, `encodeImage` |
| [trace.go](../../../tpmsim/trace.go) | **V** `tracePageLocked` | `traceNowNS`, `traceBeginCommand`, `traceFinish`, `traceLifecycle`, `TraceAfter` |
| [trace_effects.go](../../../tpmsim/trace_effects.go) | **V** `traceSeq`, `traceFault`, `traceAllocatedObject`, `traceAllocatedSession`, `traceFlushedObject`, `traceFlushedSession`, `tracePolicyDigest`, `traceContinued`, `traceConsumed`, `tracePCRExtend`, `traceContext`, `traceNVLock`, `traceNVDefined`, `traceNVUndefined`, `traceNVWritten`, `traceShutdown` | `traceHandles`, `traceAuthSessions`, `traceCreatedObject` |
| [transport.go](../../../tpmsim/transport.go) | — | `send`, `rwWrite`, `rwRead` |

## Command review list

The registry keeps the same handler signature throughout. The Go syntax scan lists fields selected directly on the handler’s TPM parameter, including reads. It cannot infer transitive effects, access through aliases or ownership of returned pointers. An empty cell still needs the ordinary command checks. Use the proposed tasks in [work.md](work.md) for change scope.

| Part 3 | Operation | Handler file | Direct fields | Primary evidence |
|---|---|---|---|---|
| §9.3 · Both | `TPM2_Startup` | [admin.go](../../../tpmsim/admin.go) | life, profile, startup | Both |
| §9.4 · Both | `TPM2_Shutdown` | [admin.go](../../../tpmsim/admin.go) | life, profile, startup | Both |
| §10.2 · Platform | `TPM2_SelfTest` | [platform_basic.go](../../../tpmsim/platform_basic.go) | — | Local |
| §10.3 · Platform | `TPM2_IncrementalSelfTest` | [platform_basic.go](../../../tpmsim/platform_basic.go) | — | Local |
| §10.4 · Platform | `TPM2_GetTestResult` | [platform_basic.go](../../../tpmsim/platform_basic.go) | life | Microsoft |
| §11.1 · Both | `TPM2_StartAuthSession` | [session_start.go](../../../tpmsim/session_start.go) | cfg, profile | Microsoft |
| §11.2 · Platform | `TPM2_PolicyRestart` | [boot_policy.go](../../../tpmsim/boot_policy.go) | — | Both |
| §12.1 · Both | `TPM2_Create` | [objects.go](../../../tpmsim/objects.go) | profile | Both |
| §12.2 · Both | `TPM2_Load` | [objects.go](../../../tpmsim/objects.go) | profile | Both |
| §12.3 · Platform | `TPM2_LoadExternal` | [external.go](../../../tpmsim/external.go) | — | Both |
| §12.4 · Both | `TPM2_ReadPublic` | [objects.go](../../../tpmsim/objects.go) | — | Both |
| §12.5 · Both | `TPM2_ActivateCredential` | [credential.go](../../../tpmsim/credential.go) | — | Microsoft |
| §12.6 · Platform | `TPM2_MakeCredential` | [attest_extra.go](../../../tpmsim/attest_extra.go) | cfg | Microsoft |
| §12.7 · Platform | `TPM2_Unseal` | [sealed.go](../../../tpmsim/sealed.go) | — | Both |
| §12.8 · Platform | `TPM2_ObjectChangeAuth` | [change_auth.go](../../../tpmsim/change_auth.go) | — | Both |
| §13.1 · Platform | `TPM2_Duplicate` | [mobility.go](../../../tpmsim/mobility.go) | cfg | Both |
| §13.3 · Platform | `TPM2_Import` | [mobility.go](../../../tpmsim/mobility.go) | — | Both |
| §14.2 · Platform | `TPM2_RSA_Encrypt` | [asymmetric.go](../../../tpmsim/asymmetric.go) | cfg | Local |
| §14.3 · Platform | `TPM2_RSA_Decrypt` | [asymmetric.go](../../../tpmsim/asymmetric.go) | cfg | Local |
| §14.4 · Platform | `TPM2_ECDH_KeyGen` | [asymmetric.go](../../../tpmsim/asymmetric.go) | cfg | Local |
| §14.5 · Platform | `TPM2_ECDH_ZGen` | [asymmetric.go](../../../tpmsim/asymmetric.go) | — | Local |
| §14.6 · Platform | `TPM2_ECC_Parameters` | [asymmetric.go](../../../tpmsim/asymmetric.go) | — | Local |
| §15.4 · Both | `TPM2_Hash` | [attest.go](../../../tpmsim/attest.go) | — | Microsoft |
| §15.5 · Platform | `TPM2_HMAC` | [keyed_hash.go](../../../tpmsim/keyed_hash.go) | — | Local |
| §16.1 · Platform | `TPM2_GetRandom` | [platform_basic.go](../../../tpmsim/platform_basic.go) | cfg | Microsoft |
| §16.2 · Platform | `TPM2_StirRandom` | [clock_control.go](../../../tpmsim/clock_control.go) | cfg | Local |
| §17.2 · Platform | `TPM2_HMAC_Start` | [keyed_hash.go](../../../tpmsim/keyed_hash.go) | — | Local |
| §17.4 · Platform | `TPM2_HashSequenceStart` | [sequences.go](../../../tpmsim/sequences.go) | — | Local |
| §17.7 · Platform | `TPM2_SequenceUpdate` | [sequences.go](../../../tpmsim/sequences.go) | — | Local |
| §17.8 · Platform | `TPM2_SequenceComplete` | [sequences.go](../../../tpmsim/sequences.go) | — | Local |
| §17.9 · Platform | `TPM2_EventSequenceComplete` | [sequences.go](../../../tpmsim/sequences.go) | — | Local |
| §18.2 · Both | `TPM2_Certify` | [attest.go](../../../tpmsim/attest.go) | — | Microsoft |
| §18.3 · Platform | `TPM2_CertifyCreation` | [attest_extra.go](../../../tpmsim/attest_extra.go) | — | Local |
| §18.4 · Both | `TPM2_Quote` | [attest.go](../../../tpmsim/attest.go) | — | Microsoft |
| §18.5 · Platform | `TPM2_GetSessionAuditDigest` | [audit_session.go](../../../tpmsim/audit_session.go) | startup | Local |
| §18.7 · Platform | `TPM2_GetTime` | [attest_extra.go](../../../tpmsim/attest_extra.go) | cfg, life | Local |
| §20.2 · Platform | `TPM2_VerifySignature` | [external.go](../../../tpmsim/external.go) | — | Both |
| §20.5 · Both | `TPM2_Sign` | [attest.go](../../../tpmsim/attest.go) | cfg | Microsoft |
| §22.2 · Both | `TPM2_PCR_Extend` | [pcr_cmds.go](../../../tpmsim/pcr_cmds.go) | — | Different |
| §22.3 · Platform | `TPM2_PCR_Event` | [pcr_event.go](../../../tpmsim/pcr_event.go) | — | Different |
| §22.4 · Both | `TPM2_PCR_Read` | [pcr_cmds.go](../../../tpmsim/pcr_cmds.go) | startup | Different |
| §22.5 · Platform | `TPM2_PCR_Allocate` | [pcr_allocate.go](../../../tpmsim/pcr_allocate.go) | device | Local |
| §22.8 · Platform | `TPM2_PCR_Reset` | [pcr_event.go](../../../tpmsim/pcr_event.go) | startup | Different |
| §23.3 · Platform | `TPM2_PolicySigned` | [policy_signed.go](../../../tpmsim/policy_signed.go) | — | Both |
| §23.4 · Both | `TPM2_PolicySecret` | [session_cmds.go](../../../tpmsim/session_cmds.go) | startup | Both |
| §23.5 · Platform | `TPM2_PolicyTicket` | [policy_signed.go](../../../tpmsim/policy_signed.go) | — | Both |
| §23.6 · Platform | `TPM2_PolicyOR` | [policy_or.go](../../../tpmsim/policy_or.go) | — | Both |
| §23.7 · Platform | `TPM2_PolicyPCR` | [boot_policy.go](../../../tpmsim/boot_policy.go) | startup | Both |
| §23.8 · Platform | `TPM2_PolicyLocality` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.9 · Platform | `TPM2_PolicyNV` | [policy_nv.go](../../../tpmsim/policy_nv.go) | — | Both |
| §23.10 · Platform | `TPM2_PolicyCounterTimer` | [policy_nv.go](../../../tpmsim/policy_nv.go) | — | Both |
| §23.11 · Platform | `TPM2_PolicyCommandCode` | [boot_policy.go](../../../tpmsim/boot_policy.go) | — | Both |
| §23.13 · Platform | `TPM2_PolicyCpHash` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.14 · Platform | `TPM2_PolicyNameHash` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.15 · Platform | `TPM2_PolicyDuplicationSelect` | [policy_duplication.go](../../../tpmsim/policy_duplication.go) | — | Both |
| §23.16 · Platform | `TPM2_PolicyAuthorize` | [external.go](../../../tpmsim/external.go) | — | Both |
| §23.17 · Platform | `TPM2_PolicyAuthValue` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.18 · Platform | `TPM2_PolicyPassword` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.19 · Both | `TPM2_PolicyGetDigest` | [session_cmds.go](../../../tpmsim/session_cmds.go) | — | Both |
| §23.20 · Platform | `TPM2_PolicyNvWritten` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Both |
| §23.21 · Platform | `TPM2_PolicyTemplate` | [policy_assert.go](../../../tpmsim/policy_assert.go) | — | Different |
| §23.22 · Platform | `TPM2_PolicyAuthorizeNV` | [policy_nv.go](../../../tpmsim/policy_nv.go) | — | Both |
| §24.1 · Both | `TPM2_CreatePrimary` | [objects.go](../../../tpmsim/objects.go) | — | Microsoft |
| §24.2 · Platform | `TPM2_HierarchyControl` | [hierarchy.go](../../../tpmsim/hierarchy.go) | — | Both |
| §24.3 · Platform | `TPM2_SetPrimaryPolicy` | [hierarchy.go](../../../tpmsim/hierarchy.go) | device, startup | Both |
| §24.6 · Platform | `TPM2_Clear` | [clear.go](../../../tpmsim/clear.go) | cfg, device, life, startup | Both |
| §24.7 · Platform | `TPM2_ClearControl` | [hierarchy.go](../../../tpmsim/hierarchy.go) | device | Both |
| §24.8 · Platform | `TPM2_HierarchyChangeAuth` | [hierarchy.go](../../../tpmsim/hierarchy.go) | device, startup | Both |
| §25.2 · Both | `TPM2_DictionaryAttackLockReset` | [admin.go](../../../tpmsim/admin.go) | device, profile | Both |
| §25.3 · Platform | `TPM2_DictionaryAttackParameters` | [da_parameters.go](../../../tpmsim/da_parameters.go) | — | Both |
| §28.2 · Platform | `TPM2_ContextSave` | [context.go](../../../tpmsim/context.go) | startup | Both |
| §28.3 · Platform | `TPM2_ContextLoad` | [context.go](../../../tpmsim/context.go) | startup | Both |
| §28.4 · Both | `TPM2_FlushContext` | [objects.go](../../../tpmsim/objects.go) | startup | Microsoft |
| §28.5 · Platform | `TPM2_EvictControl` | [evict.go](../../../tpmsim/evict.go) | device | Both |
| §29.1 · Platform | `TPM2_ReadClock` | [platform_basic.go](../../../tpmsim/platform_basic.go) | life | Both |
| §29.2 · Platform | `TPM2_ClockSet` | [clock_control.go](../../../tpmsim/clock_control.go) | device | Local |
| §29.3 · Platform | `TPM2_ClockRateAdjust` | [clock_control.go](../../../tpmsim/clock_control.go) | life | Local |
| §30.2 · Both | `TPM2_GetCapability` | [capability_cmds.go](../../../tpmsim/capability_cmds.go) | — | Different |
| §30.3 · Platform | `TPM2_TestParms` | [test_parms.go](../../../tpmsim/test_parms.go) | — | Local |
| §31.3 · Both | `TPM2_NV_DefineSpace` | [nv.go](../../../tpmsim/nv.go) | device, profile | Both |
| §31.4 · Both | `TPM2_NV_UndefineSpace` | [nv.go](../../../tpmsim/nv.go) | device | Both |
| §31.5 · Platform | `TPM2_NV_UndefineSpaceSpecial` | [nv.go](../../../tpmsim/nv.go) | device | Both |
| §31.6 · Both | `TPM2_NV_ReadPublic` | [nv.go](../../../tpmsim/nv.go) | — | Both |
| §31.7 · Both | `TPM2_NV_Write` | [nv.go](../../../tpmsim/nv.go) | device, profile | Different |
| §31.8 · Platform | `TPM2_NV_Increment` | [nv_special.go](../../../tpmsim/nv_special.go) | device | Both |
| §31.9 · Platform | `TPM2_NV_Extend` | [nv_special.go](../../../tpmsim/nv_special.go) | profile | Local |
| §31.10 · Platform | `TPM2_NV_SetBits` | [nv_special.go](../../../tpmsim/nv_special.go) | — | Local |
| §31.11 · Platform | `TPM2_NV_WriteLock` | [nv_lock.go](../../../tpmsim/nv_lock.go) | device | Both |
| §31.13 · Both | `TPM2_NV_Read` | [nv.go](../../../tpmsim/nv.go) | profile | Both |
| §31.14 · Platform | `TPM2_NV_ReadLock` | [nv_lock.go](../../../tpmsim/nv_lock.go) | device | Local |
| §31.15 · Platform | `TPM2_NV_ChangeAuth` | [change_auth.go](../../../tpmsim/change_auth.go) | device | Both |
| §31.16 · Platform | `TPM2_NV_Certify` | [nv_certify.go](../../../tpmsim/nv_certify.go) | profile | Local |
