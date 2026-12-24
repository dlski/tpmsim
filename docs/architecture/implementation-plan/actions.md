# Command action review

The table covers each Part 3 action. Shared admission, authorization accounting, session updates, elapsed time and diagnostic traces surround the action. The linked test is the primary case from [parity evidence](../../conformance/parity.md). Its scope can be narrower than the listed effect. A command can consume entropy or create temporary values before it publishes a resource.

For excess parameters, `endParameters` preserves an earlier reader error and otherwise reports SIZE. `platformExactParams` handles exact widths including indexed truncation. After the second review, policy handlers use the same [completion check](../../../tpmsim/request.go) before changing any assertions. [Reference tests](../../../refsim/command_boundaries_test.go) read the digest after refusal. See the [request checks](../../../tpmsim/request.go) and [boundary cases](../../../tpmsim/conformance/command_boundaries_test.go).

| Command | Parameter completion | First action effect or returned result | Existing case |
|---|---|---|---|
| [`TPM2_Startup`](../../../tpmsim/admin.go) | `endParameters` | Apply start or resume transition | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_Shutdown`](../../../tpmsim/admin.go) | `endParameters` | Set shutdown marker | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_SelfTest`](../../../tpmsim/platform_basic.go) | `platformExactParams(1)` | Publish diagnostic result | [TestPlatformControlsSelfTest](../../../refsim/platform_controls_test.go#L28) (Both) |
| [`TPM2_IncrementalSelfTest`](../../../tpmsim/platform_basic.go) | `platformExactParams(4+int(n)*2)` | Run diagnostics for a nonempty list and return remaining work | [TestPlatformControlsIncrementalSelfTest](../../../refsim/platform_controls_test.go#L61) (Different) |
| [`TPM2_GetTestResult`](../../../tpmsim/platform_basic.go) | `platformExactParams(0)` | Read the last diagnostic result | [TestPlatformParameterProtection](../../../refsim/command_sessions_test.go#L18) (Both) |
| [`TPM2_StartAuthSession`](../../../tpmsim/session_start.go) | `reader remainder, COMMAND_SIZE` | Install session in a free slot | [TestPlatformParameterProtection](../../../refsim/command_sessions_test.go#L18) (Both) |
| [`TPM2_PolicyRestart`](../../../tpmsim/boot_policy.go) | `endParameters` | Reset policy digest and restrictions | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_Create`](../../../tpmsim/objects.go) | `reader remainder, COMMAND_SIZE` | Produce public area and wrapped child without loading | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_Load`](../../../tpmsim/objects.go) | `reader remainder, COMMAND_SIZE` | Install transient object | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_LoadExternal`](../../../tpmsim/external.go) | `reader remainder, COMMAND_SIZE` | Install transient object | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_ReadPublic`](../../../tpmsim/objects.go) | `endParameters` | Return public area and Names | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_ActivateCredential`](../../../tpmsim/credential.go) | `endParameters` | Return the recovered credential for the named object | [TestFlowAgreement](../../../refsim/flows_test.go#L253) (Both) |
| [`TPM2_MakeCredential`](../../../tpmsim/attest_extra.go) | `endParameters` | Return the credential blob and encrypted secret | [TestDeviceMakeCredential](../../../refsim/flows_test.go#L275) (Both) |
| [`TPM2_Unseal`](../../../tpmsim/sealed.go) | `empty parameter area` | Return the sealed payload | [TestMeasuredUnseal](../../../refsim/reauth_test.go#L76) (Both) |
| [`TPM2_ObjectChangeAuth`](../../../tpmsim/change_auth.go) | `endParameters` | Return a rewrapped private blob. The loaded credential stays unchanged | [TestSealedObjectReauthorization](../../../refsim/reauth_test.go#L14) (Both) |
| [`TPM2_Duplicate`](../../../tpmsim/mobility.go) | `endParameters` | Return the duplication package for the selected parent | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_Import`](../../../tpmsim/mobility.go) | `endParameters` | Return a private blob bound to the importing parent | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_RSA_Encrypt`](../../../tpmsim/asymmetric.go) | `endParameters` | Return ciphertext for the selected public key | [TestAsymmetricRSAInterop](../../../refsim/asymmetric_test.go#L164) (Both) |
| [`TPM2_RSA_Decrypt`](../../../tpmsim/asymmetric.go) | `endParameters` | Return the decrypted message | [TestAsymmetricRSAInterop](../../../refsim/asymmetric_test.go#L164) (Both) |
| [`TPM2_ECDH_KeyGen`](../../../tpmsim/asymmetric.go) | `endParameters` | Return an ephemeral public point and shared point | [TestAsymmetricECDHInterop](../../../refsim/asymmetric_test.go#L290) (Both) |
| [`TPM2_ECDH_ZGen`](../../../tpmsim/asymmetric.go) | `endParameters` | Return the shared point for the supplied peer point | [TestAsymmetricECDHInterop](../../../refsim/asymmetric_test.go#L290) (Both) |
| [`TPM2_ECC_Parameters`](../../../tpmsim/asymmetric.go) | `endParameters` | Return public curve parameters | [TestAsymmetricECCParameters](../../../refsim/asymmetric_test.go#L462) (Different) |
| [`TPM2_Hash`](../../../tpmsim/attest.go) | `endParameters` | Return the digest and validation ticket | [TestFlowAgreement](../../../refsim/flows_test.go#L253) (Both) |
| [`TPM2_HMAC`](../../../tpmsim/keyed_hash.go) | `endParameters` | Return the message authentication code | [TestStreamKeyedHashHMAC](../../../refsim/streams_test.go#L107) (Both) |
| [`TPM2_GetRandom`](../../../tpmsim/platform_basic.go) | `platformExactParams(2)` | Draw and return bytes from the configured random source | [TestPlatformParameterProtection](../../../refsim/command_sessions_test.go#L18) (Both) |
| [`TPM2_StirRandom`](../../../tpmsim/clock_control.go) | `endParameters` | Consume host entropy | [TestPlatformControlsStirRandom](../../../refsim/platform_controls_test.go#L107) (Both) |
| [`TPM2_HMAC_Start`](../../../tpmsim/keyed_hash.go) | `endParameters` | Install sequence in transient slot | [TestStreamKeyedHashHMAC](../../../refsim/streams_test.go#L107) (Both) |
| [`TPM2_HashSequenceStart`](../../../tpmsim/sequences.go) | `endParameters` | Install sequence in transient slot | [TestStreamHashSequence](../../../refsim/streams_test.go#L195) (Both) |
| [`TPM2_SequenceUpdate`](../../../tpmsim/sequences.go) | `endParameters` | Update running sequence | [TestStreamHashSequence](../../../refsim/streams_test.go#L195) (Both) |
| [`TPM2_SequenceComplete`](../../../tpmsim/sequences.go) | `endParameters` | Update sequence with final block, finish and flush | [TestStreamHashSequence](../../../refsim/streams_test.go#L195) (Both) |
| [`TPM2_EventSequenceComplete`](../../../tpmsim/sequences.go) | `endParameters` | Finish measurement, extend selected PCR if present and release sequence | [TestStreamEventSequence](../../../refsim/streams_test.go#L368) (Both) |
| [`TPM2_Certify`](../../../tpmsim/attest.go) | `endParameters` | Return attestation of the object identity and signature | [TestFlowAgreement](../../../refsim/flows_test.go#L253) (Both) |
| [`TPM2_CertifyCreation`](../../../tpmsim/attest_extra.go) | `endParameters` | Return attestation of the creation evidence and signature | [TestSignedEvidenceCertifyCreation](../../../refsim/signed_evidence_test.go#L109) (Both) |
| [`TPM2_Quote`](../../../tpmsim/attest.go) | `endParameters` | Return a signed attestation over the selected PCRs | [TestFlowAgreement](../../../refsim/flows_test.go#L253) (Both) |
| [`TPM2_GetSessionAuditDigest`](../../../tpmsim/audit_session.go) | `endParameters` | Return signed session audit evidence | [TestSignedEvidenceGetSessionAuditDigest](../../../refsim/signed_evidence_test.go#L267) (Both) |
| [`TPM2_GetCommandAuditDigest`](../../../tpmsim/command_audit.go) | `endParameters` | Report the audit counter, digest and command list digest. Clear the running digest after signing | [TestCommandAuditDigestAndSignedReport](../../../refsim/command_audit_test.go#L284) (Both) |
| [`TPM2_GetTime`](../../../tpmsim/attest_extra.go) | `endParameters` | Return attested device time and clock information | [TestSignedEvidenceGetTime](../../../refsim/signed_evidence_test.go#L181) (Both) |
| [`TPM2_VerifySignature`](../../../tpmsim/external.go) | `endParameters` | Return a verification ticket | [TestApprovedOwnerPolicy](../../../refsim/owner_policy_test.go#L19) (Both) |
| [`TPM2_Sign`](../../../tpmsim/attest.go) | `endParameters` | Return the signature for the supplied digest | [TestFlowAgreement](../../../refsim/flows_test.go#L253) (Both) |
| [`TPM2_SetCommandCodeAuditStatus`](../../../tpmsim/command_audit.go) | `endParameters` | Change the audit hash or edit the list of audited commands | [TestCommandAuditCapabilityAndStatus](../../../refsim/command_audit_test.go#L215) (Both) |
| [`TPM2_PCR_Extend`](../../../tpmsim/pcr_cmds.go) | `endParameters` | Extend applicable banks and advance generation for actual extensions | [TestPCRStateWorkflow](../../../refsim/pcr_state_test.go#L40) (Different) |
| [`TPM2_PCR_Event`](../../../tpmsim/pcr_event.go) | `parsePCREventData → endParameters` | Extend applicable banks and advance generation for actual extensions | [TestPCRStateWorkflow](../../../refsim/pcr_state_test.go#L40) (Different) |
| [`TPM2_PCR_Read`](../../../tpmsim/pcr_cmds.go) | `endParameters` | Return selected PCR values and generation | [TestPCRStateWorkflow](../../../refsim/pcr_state_test.go#L40) (Different) |
| [`TPM2_PCR_Allocate`](../../../tpmsim/pcr_allocate.go) | `endParameters` | Store accepted allocation for next start | [TestBankAllocationResetActivation](../../../refsim/bank_allocation_test.go#L201) (Different) |
| [`TPM2_PCR_Reset`](../../../tpmsim/pcr_event.go) | `endParameters` | Reset selected register and update generation | [TestPCRStateWorkflow](../../../refsim/pcr_state_test.go#L40) (Different) |
| [`TPM2_PolicySigned`](../../../tpmsim/policy_signed.go) | `endParameters` | Bind approved constraints and update the signed policy digest | [TestSignedPolicyTicket](../../../refsim/signed_policy_test.go#L93) (Both) |
| [`TPM2_PolicySecret`](../../../tpmsim/session_cmds.go) | `endParameters` | Bind supplied constraints and update policy digest | [TestMeasuredUnseal](../../../refsim/reauth_test.go#L76) (Both) |
| [`TPM2_PolicyTicket`](../../../tpmsim/policy_signed.go) | `endParameters` | Apply ticket constraints and advance the policy digest | [TestSignedPolicyTicket](../../../refsim/signed_policy_test.go#L93) (Both) |
| [`TPM2_PolicyOR`](../../../tpmsim/policy_or.go) | `endParameters` | Replace the branch digest with the combined policy digest | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyPCR`](../../../tpmsim/boot_policy.go) | `endParameters` | Advance the digest and retain the applicable PCR generation | [TestMeasuredUnseal](../../../refsim/reauth_test.go#L76) (Both) |
| [`TPM2_PolicyLocality`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and narrow accepted localities | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyNV`](../../../tpmsim/policy_nv.go) | `policyCompareOperand` | Advance the digest for the accepted NV assertion | [TestNVPolicyDecisions](../../../refsim/nv_policy_test.go#L60) (Both) |
| [`TPM2_PolicyCounterTimer`](../../../tpmsim/policy_nv.go) | `policyCompareOperand` | Advance the digest for the accepted time comparison | [TestNVPolicyDecisions](../../../refsim/nv_policy_test.go#L60) (Both) |
| [`TPM2_PolicyCommandCode`](../../../tpmsim/boot_policy.go) | `endParameters` | Bind the policy to one command and update the digest | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyPhysicalPresence`](../../../tpmsim/policy_assert.go) | `endParameters` | Extend the policy digest and require physical presence when authorizing use | [TestPolicyPresenceOnEngines](../../../refsim/policy_presence_test.go#L57) (Different) |
| [`TPM2_PolicyCpHash`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and bind the request hash | [TestPolicyRestrictions](../../../refsim/restrictions_test.go#L10) (Both) |
| [`TPM2_PolicyNameHash`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and record the required Name hash | [TestPolicyRestrictions](../../../refsim/restrictions_test.go#L10) (Both) |
| [`TPM2_PolicyDuplicationSelect`](../../../tpmsim/policy_duplication.go) | `endParameters` | Apply the duplication constraint and Name hash | [TestMigrationRoundTrip](../../../refsim/migration_test.go#L17) (Both) |
| [`TPM2_PolicyAuthorize`](../../../tpmsim/external.go) | `endParameters` | Replace the approved digest with the authorizing policy | [TestApprovedOwnerPolicy](../../../refsim/owner_policy_test.go#L19) (Both) |
| [`TPM2_PolicyAuthValue`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and require credential-based authorization | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyPassword`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and require password authorization | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyGetDigest`](../../../tpmsim/session_cmds.go) | `endParameters` | Return policy digest | [TestDifferentialPolicyState](../../../refsim/policy_state_test.go#L208) (Both) |
| [`TPM2_PolicyNvWritten`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and require the selected WRITTEN state | [TestPolicyRestrictions](../../../refsim/restrictions_test.go#L10) (Both) |
| [`TPM2_PolicyTemplate`](../../../tpmsim/policy_assert.go) | `endParameters` | Advance the digest and retain the required template hash | [TestPolicyRestrictions](../../../refsim/restrictions_test.go#L10) (Different) |
| [`TPM2_PolicyAuthorizeNV`](../../../tpmsim/policy_nv.go) | `endParameters` | Replace the digest with the NV-authorized policy | [TestNVPolicyDecisions](../../../refsim/nv_policy_test.go#L60) (Both) |
| [`TPM2_CreatePrimary`](../../../tpmsim/objects.go) | `endParameters` | Install transient object | [TestCreatePrimary](../../../refsim/diff_test.go#L313) (Both) |
| [`TPM2_HierarchyControl`](../../../tpmsim/hierarchy.go) | `endParameters` | Update enable switch and flush affected objects on disable | [TestHierarchyLifecycle](../../../refsim/hierarchy_test.go#L13) (Both) |
| [`TPM2_SetPrimaryPolicy`](../../../tpmsim/hierarchy.go) | `endParameters` | Replace selected hierarchy policy | [TestApprovedOwnerPolicy](../../../refsim/owner_policy_test.go#L19) (Both) |
| [`TPM2_Clear`](../../../tpmsim/clear.go) | `endParameters` | Publish replacement ownership material and clear affected state | [TestHierarchyLifecycle](../../../refsim/hierarchy_test.go#L13) (Both) |
| [`TPM2_ClearControl`](../../../tpmsim/hierarchy.go) | `endParameters` | Update disable-clear flag | [TestHierarchyLifecycle](../../../refsim/hierarchy_test.go#L13) (Both) |
| [`TPM2_HierarchyChangeAuth`](../../../tpmsim/hierarchy.go) | `endParameters` | Replace hierarchy credential | [TestHierarchyLifecycle](../../../refsim/hierarchy_test.go#L13) (Both) |
| [`TPM2_DictionaryAttackLockReset`](../../../tpmsim/admin.go) | `endParameters` | Clear failure state and re-evaluate lockout | [TestNVAuthorizationLifecycle](../../../refsim/lockout_test.go#L15) (Both) |
| [`TPM2_DictionaryAttackParameters`](../../../tpmsim/da_parameters.go) | `platformExactParams(12)` | Replace limits and re-evaluate recovery | [TestNVAuthorizationLifecycle](../../../refsim/lockout_test.go#L15) (Both) |
| [`TPM2_ContextSave`](../../../tpmsim/context.go) | `endParameters` | Advance context sequence and reserve saved session slot where applicable | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_ContextLoad`](../../../tpmsim/context.go) | `round-trip encoded length` | Reinstall object or session | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_FlushContext`](../../../tpmsim/objects.go) | `exactly 4 bytes` | Remove loaded resource or saved reservation | [TestContextCommandsRejectSessions](../../../refsim/command_sessions_test.go#L190) (Both) |
| [`TPM2_EvictControl`](../../../tpmsim/evict.go) | `reader remainder, COMMAND_SIZE` | Install or remove persistent object | [TestApprovedOwnerPolicy](../../../refsim/owner_policy_test.go#L19) (Both) |
| [`TPM2_ReadClock`](../../../tpmsim/platform_basic.go) | `platformExactParams(0)` | Return time and clock information | [TestLifecycleParity](../../../refsim/lifecycle_test.go#L21) (Both) |
| [`TPM2_ClockSet`](../../../tpmsim/clock_control.go) | `platformExactParams(8)` | Advance Clock to accepted value | [TestPlatformControlsClockSet](../../../refsim/platform_controls_test.go#L136) (Both) |
| [`TPM2_ClockRateAdjust`](../../../tpmsim/clock_control.go) | `platformExactParams(1)` | Update clock rate | [TestPlatformControlsClockRateAdjust](../../../refsim/platform_controls_test.go#L174) (Both) |
| [`TPM2_GetCapability`](../../../tpmsim/capability_cmds.go) | `endParameters` | Return the requested capability page and continuation flag | [TestCommandAttributeParity](../../../refsim/command_attributes_test.go#L93) (Different) |
| [`TPM2_TestParms`](../../../tpmsim/test_parms.go) | `endParameters` | Return the verdict on the proposed public parameters | [TestPlatformControlsTestParms](../../../refsim/platform_controls_test.go#L205) (Different) |
| [`TPM2_NV_DefineSpace`](../../../tpmsim/nv.go) | `endParameters` | Install unwritten index | [TestNVStateTrajectory](../../../refsim/nv_state_test.go#L15) (Both) |
| [`TPM2_NV_UndefineSpace`](../../../tpmsim/nv.go) | `platformExactParams(0)` | Remove index | [TestNVStateTrajectory](../../../refsim/nv_state_test.go#L15) (Both) |
| [`TPM2_NV_UndefineSpaceSpecial`](../../../tpmsim/nv.go) | `platformExactParams(0)` | Remove index | [TestPlatformPolicyDelete](../../../refsim/hierarchy_test.go#L106) (Both) |
| [`TPM2_NV_ReadPublic`](../../../tpmsim/nv.go) | `endParameters` | Return the public index definition and Name | [TestNVStateTrajectory](../../../refsim/nv_state_test.go#L15) (Both) |
| [`TPM2_NV_Write`](../../../tpmsim/nv.go) | `endParameters` | Write the validated range and set WRITTEN | [TestNVWriteBoundary](../../../refsim/nv_state_test.go#L271) (Different) |
| [`TPM2_NV_Increment`](../../../tpmsim/nv_special.go) | `platformExactParams(0)` | Advance counter and retain maximum | [TestNVCounterStateTrajectory](../../../refsim/nv_state_test.go#L160) (Both) |
| [`TPM2_NV_Extend`](../../../tpmsim/nv_special.go) | `readNVExtendData` | Commit the extended digest and set WRITTEN | [TestNVOperationsExtend](../../../refsim/nv_operations_test.go#L61) (Both) |
| [`TPM2_NV_SetBits`](../../../tpmsim/nv_special.go) | `platformExactParams(8)` | Commit the bitwise union and set WRITTEN | [TestNVOperationsSetBits](../../../refsim/nv_operations_test.go#L119) (Both) |
| [`TPM2_NV_WriteLock`](../../../tpmsim/nv_lock.go) | `platformExactParams(0)` | Set the write lock if clear | [TestNVStateTrajectory](../../../refsim/nv_state_test.go#L15) (Both) |
| [`TPM2_NV_GlobalWriteLock`](../../../tpmsim/nv_lock.go) | `platformExactParams(0)` | Write-lock all NV indices with GLOBALLOCK | [TestNVGlobalWriteLock](../../../refsim/nv_global_test.go#L83) (Both) |
| [`TPM2_NV_Read`](../../../tpmsim/nv.go) | `endParameters` | Return the validated byte range | [TestNVStateTrajectory](../../../refsim/nv_state_test.go#L15) (Both) |
| [`TPM2_NV_ReadLock`](../../../tpmsim/nv_lock.go) | `platformExactParams(0)` | Set the read lock if clear | [TestNVOperationsReadLock](../../../refsim/nv_operations_test.go#L175) (Both) |
| [`TPM2_NV_ChangeAuth`](../../../tpmsim/change_auth.go) | `endParameters` | Replace index credential | [TestNVAuthorizationLifecycle](../../../refsim/lockout_test.go#L15) (Both) |
| [`TPM2_NV_Certify`](../../../tpmsim/nv_certify.go) | `endParameters` | Return attested index data or its digest | [TestNVOperationsCertify](../../../refsim/nv_operations_test.go#L257) (Both) |
