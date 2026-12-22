# Command parity evidence

Use this table to answer *what did we actually compare?* The [command directory](../tcg/commands.md) gives the profile, TCG Part 3 clause and implementation for the same rows. The [scope notes](README.md) explain profile limits and the [reference guide](../../refsim/README.md) gives the commands to reproduce a result.

| Evidence | Meaning |
|---|---|
| Both | The named case runs on tpmsim, Microsoft and swtpm. The row identifies any steps limited to one engine. |
| Microsoft | The case runs on tpmsim and the Microsoft software TPM. |
| Different | The tests pin a difference in a field or response code. Read the case before treating a difference as a defect. |
| Local | A Go test exercises this behavior. An independent TPM comparison is still open for this row. |

Each row names one primary test. A case may compare a return code, a host calculation, a public value or a later effect. Success applies only to the stated case. For example, an accepted protected command says nothing about every authorization combination. In migration tests the receiving device shares its public area and the sender returns the wrapped duplicate and encrypted seed. Each engine keeps its own storage keys, nonces and opaque contexts.

Supplemental comparisons run on both reference engines. [TestObjectAuthSize](../../refsim/object_auth_size_test.go) checks the credential boundaries of CreatePrimary, Create and ObjectChangeAuth for SHA-256, including follow-up use of the original and reloaded objects. [TestPasswordNonceSize and TestPolicyParameterEnd](../../refsim/command_boundaries_test.go) check session selectors on HierarchyChangeAuth and surplus bytes on PolicyRestart, PolicyAuthValue, PolicyPassword, PolicyGetDigest, PolicyCommandCode and PolicyCpHash. The latter test reads the policy digest after each refusal.

Run `make test` for local checks and `make test-swtpm` for the full reference set. When a test moves, `make update-commands` refreshes the links. A reviewer must supply the scope and evidence for each new registry entry.

| Command | Evidence | Test | What the case checks |
|---|---|---|---|
| `TPM2_Startup` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Reset, second-start refusal and unchanged boot state. Restart and resume use swtpm only. |
| `TPM2_Shutdown` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | CLEAR then reset on both. STATE followed by CLEAR or STATE on swtpm. |
| `TPM2_SelfTest` | Local | [TestPlatformBasicSelfTestAndGetTestResult](../../tpmsim/conformance/platform_basic_test.go#L299) | Platform command and subsequent test result. Simulated self-test. |
| `TPM2_IncrementalSelfTest` | Local | [TestIncrementalSelfTest](../../tpmsim/conformance/platform_basic_test.go#L348) | Algorithm-list handling and result. |
| `TPM2_GetTestResult` | Microsoft | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Protected response and authorization. |
| `TPM2_StartAuthSession` | Microsoft | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Protected caller or TPM nonce and SHA-256 nonce length. |
| `TPM2_PolicyRestart` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Return a trial policy to the initial digest. |
| `TPM2_Create` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Create a migratable P-256 signing child with its policy bound to the receiving storage parent. |
| `TPM2_Load` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Load the original and the imported child and compare both Names to the original public area. |
| `TPM2_LoadExternal` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Load the destination RSA public area on a separate sender and compare its Name. Public keys only. |
| `TPM2_ReadPublic` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Match each primary Name before shutdown and again for restored objects on swtpm. |
| `TPM2_ActivateCredential` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Activate TPM-generated and host-generated credentials. |
| `TPM2_MakeCredential` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Produce a credential for activation on the same device. |
| `TPM2_Unseal` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Compare the application value, then require PCR_CHANGED after PCR 7 changes. |
| `TPM2_ObjectChangeAuth` | Both | [TestSealedObjectReauthorization](../../refsim/reauth_test.go#L14) | The loaded object keeps its credential. Only the reloaded private blob accepts the replacement. |
| `TPM2_Duplicate` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Reject the wrong destination. Transfer a P-256 child to the permitted RSA parent in both directions with each reference. |
| `TPM2_Import` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Reject a damaged duplicate. Load the valid one and verify a signature with the original public key. |
| `TPM2_RSA_Encrypt` | Local | [TestRSAEncryptDecryptTypedInterop](../../tpmsim/asymmetric_test.go#L158) | Typed RSA encryption and host interoperability. |
| `TPM2_RSA_Decrypt` | Local | [TestRSAEncryptDecryptTypedInterop](../../tpmsim/asymmetric_test.go#L158) | Recover the plaintext with the TPM key. |
| `TPM2_ECDH_KeyGen` | Local | [TestECDHZGenTypedAndKeyGenInterop](../../tpmsim/asymmetric_test.go#L371) | Check the generated point and shared result. |
| `TPM2_ECDH_ZGen` | Local | [TestECDHZGenTypedAndKeyGenInterop](../../tpmsim/asymmetric_test.go#L371) | Compare the shared point with host computation. |
| `TPM2_ECC_Parameters` | Local | [TestECCParametersRawMatchesCurves](../../tpmsim/asymmetric_test.go#L532) | Compare encoded curve parameters with host curves. |
| `TPM2_Hash` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Use the resulting digest and validation ticket for restricted signing. |
| `TPM2_HMAC` | Local | [TestKeyedHashHMACKnownMACAndStreaming](../../tpmsim/conformance/keyed_hash_test.go#L148) | Check the MAC against host output. |
| `TPM2_GetRandom` | Microsoft | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Accept a protected eight-byte request. No randomness assessment. |
| `TPM2_StirRandom` | Local | [TestClockControlStirRandomTransport](../../tpmsim/clock_control_test.go#L396) | Accept input through the command transport. |
| `TPM2_HMAC_Start` | Local | [TestKeyedHashHMACKnownMACAndStreaming](../../tpmsim/conformance/keyed_hash_test.go#L148) | Start a streaming MAC and check the final result. |
| `TPM2_HashSequenceStart` | Local | [TestHashSequenceChunkedFinalizeAndTickets](../../tpmsim/conformance/sequences_test.go#L157) | Create a sequence for chunked hashing. |
| `TPM2_SequenceUpdate` | Local | [TestHashSequenceChunkedFinalizeAndTickets](../../tpmsim/conformance/sequences_test.go#L157) | Feed chunks in order and check the final digest. |
| `TPM2_SequenceComplete` | Local | [TestHashSequenceChunkedFinalizeAndTickets](../../tpmsim/conformance/sequences_test.go#L157) | Finish the hash and inspect the ticket. |
| `TPM2_EventSequenceComplete` | Local | [TestEventSequenceMultiBankAndExtend](../../tpmsim/conformance/sequences_test.go#L346) | Complete an event across PCR banks and check the extension. |
| `TPM2_Certify` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Certify a key and verify the attestation signature per device. |
| `TPM2_CertifyCreation` | Local | [TestAttestExtraCertifyCreation](../../tpmsim/conformance/attest_extra_test.go#L58) | Exercise creation evidence and ticket handling. |
| `TPM2_Quote` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Verify the returned quote signature on each device. |
| `TPM2_GetSessionAuditDigest` | Local | [TestSessionAuditDigestHostParity](../../tpmsim/conformance/audit_session_test.go#L141) | Compare signed session audit evidence with the host digest. |
| `TPM2_GetTime` | Local | [TestAttestExtraGetTime](../../tpmsim/conformance/attest_extra_test.go#L214) | Inspect the signed time attestation. |
| `TPM2_VerifySignature` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Verify the authority signature and use the owner ticket to approve a policy. |
| `TPM2_Sign` | Microsoft | [TestFlowAgreement](../../refsim/flows_test.go#L255) | Verify a restricted signature and reject a digest that does not match the ticket. |
| `TPM2_PCR_Extend` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | SHA-256 PCRs 7 and 16 agree on bytes. PCR 16 advances the counter only on platform and Microsoft. |
| `TPM2_PCR_Event` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Check PCR 16 value and counter delta (4 or 0). The typed client omits the returned digest list. |
| `TPM2_PCR_Read` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Compare selected bank, indices and digest order. Initial counters are 21 or 20. |
| `TPM2_PCR_Allocate` | Local | [TestPCRAllocateWireMergeAndResetActivation](../../tpmsim/pcr_allocate_test.go#L191) | Check bank selection and activation at reset. |
| `TPM2_PCR_Reset` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Check PCR 16 clearing and counter delta (1 or 0). Refusing PCR 7 at locality zero preserves state. |
| `TPM2_PolicySigned` | Both | [TestSignedPolicyTicket](../../refsim/signed_policy_test.go#L94) | Check the nonce-bound authorization, digest and nonempty AUTH_SIGNED ticket. |
| `TPM2_PolicySecret` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Use endorsement authorization with a PCR assertion to release sealed data. Negative expiration tickets remain outside this profile. |
| `TPM2_PolicyTicket` | Both | [TestSignedPolicyTicket](../../refsim/signed_policy_test.go#L94) | Redeem a PolicySigned ticket on a fresh session. Changing it fails at parameter 5 without advancing the digest. |
| `TPM2_PolicyOR` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Trial branch-list digest from the zero base. |
| `TPM2_PolicyPCR` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Compare a real PCR 7 assertion to a host calculation. An intervening extend invalidates use. |
| `TPM2_PolicyLocality` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Compare the trial locality assertion digest. |
| `TPM2_PolicyNV` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L61) | Compare two NV bytes at offset 2. A mismatch preserves the digest. |
| `TPM2_PolicyCounterTimer` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L61) | Test equality and mismatch on the Safe flag in TPMS_TIME_INFO. |
| `TPM2_PolicyCommandCode` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Real conflict identifies parameter 1, retains the digest and permits a later assertion. |
| `TPM2_PolicyCpHash` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Compare the SHA-256 digest and reject a subsequent Name hash without mutation. |
| `TPM2_PolicyNameHash` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Compare the real Name hash assertion digest. See PolicyTemplate for order-dependent behavior. |
| `TPM2_PolicyDuplicationSelect` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Pin the destination Name with includeObject clear. Enforce both Names on Duplicate. |
| `TPM2_PolicyAuthorize` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | A mismatched policy reference fails at parameter 4. Correct approval authorizes persistence. |
| `TPM2_PolicyAuthValue` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Trial extension and successful real assertion after a refusal. [Lockout](../../refsim/protected_policy_lockout_test.go) also covers authorization with a protected credential. |
| `TPM2_PolicyPassword` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Check the digest operation shared with PolicyAuthValue. [Lockout](../../refsim/protected_policy_lockout_test.go) also checks password use during lockout. |
| `TPM2_PolicyGetDigest` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L210) | Read SHA-256 policy state after each step and after refusal. |
| `TPM2_PolicyNvWritten` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Set the written assertion then reject the opposite value at parameter 1 without mutation. |
| `TPM2_PolicyTemplate` | Different | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | After NameHash, tpmsim and Microsoft reject Template. The tested swtpm accepts it and extends the digest. All reject the reverse order. |
| `TPM2_PolicyAuthorizeNV` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L61) | Match an NV-stored SHA-256 policy. An unapproved session retains its previous digest. |
| `TPM2_CreatePrimary` | Microsoft | [TestCreatePrimary](../../refsim/diff_test.go#L313) | Compare RSA and ECC EK creation data and creation hash. |
| `TPM2_HierarchyControl` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L15) | Disable owner primaries and restore owner access with platform authority. |
| `TPM2_SetPrimaryPolicy` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Install the signing authority policy for the owner and exercise it with EvictControl. |
| `TPM2_Clear` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L15) | Verify owner NV removal and rejection of the old owner credential. |
| `TPM2_ClearControl` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L15) | Disable Clear, check refusal and retained NV state, then allow Clear. [Permanent flags](../../refsim/permanent_flags_test.go) checks the wire bit independently of lockout. |
| `TPM2_HierarchyChangeAuth` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L15) | Replace the owner credential and require it for the next authorized operation. |
| `TPM2_DictionaryAttackLockReset` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Reset the counter and read the NV index with the new credential after lockout. |
| `TPM2_DictionaryAttackParameters` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Read back limits and failure counts through lockout. Elapsed recovery uses separate local clock tests. |
| `TPM2_ContextSave` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Save policy, ordinary and stClear contexts before power transitions. |
| `TPM2_ContextLoad` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Check reset invalidation on both. Verify selective survival, policy digest, stale PCR assertion refusal and object Names with swtpm. |
| `TPM2_FlushContext` | Microsoft | [TestContextCommandsRejectSessions](../../refsim/command_sessions_test.go#L185) | Reject the sessions tag. This case only checks framing. |
| `TPM2_EvictControl` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Persist with an approved policy. Check session reset, occupied slot refusal, survival after flush and removal. |
| `TPM2_ReadClock` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Check Safe, resetCount and restartCount. Elapsed milliseconds vary by device. |
| `TPM2_ClockSet` | Local | [TestClockControlClockSetTransport](../../tpmsim/clock_control_test.go#L157) | Set the clock through the command transport. |
| `TPM2_ClockRateAdjust` | Local | [TestClockControlClockRateAdjustTransport](../../tpmsim/clock_control_test.go#L216) | Exercise clock rate settings through the wire interface. |
| `TPM2_GetCapability` | Different | [TestFixedPropertyComparison](../../refsim/properties_test.go#L54) | Matched fixed properties except command counts. Empty authorization area also differs in TestFraming. Compare [attributes](../../refsim/command_attributes_test.go), [parameter boundaries](../../refsim/capability_parameter_end_test.go), [inventory](../../refsim/variable_nv_inventory_test.go) and the [disabled hierarchy difference](README.md#nv-handle-visibility). |
| `TPM2_TestParms` | Local | [TestTestParmsTypedSuccess](../../tpmsim/conformance/test_parms_test.go#L95) | Accept the tested parameter sets. |
| `TPM2_NV_DefineSpace` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Define an ordinary index and inspect its initial public area. [Canonical credentials](../../refsim/nv_auth_normalization_test.go) and [property counts](../../refsim/variable_nv_inventory_test.go) are checked separately. |
| `TPM2_NV_UndefineSpace` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Verify that public lookup fails after removal. |
| `TPM2_NV_UndefineSpaceSpecial` | Both | [TestPlatformPolicyDelete](../../refsim/hierarchy_test.go#L136) | Refuse ordinary deletion, then remove a platform-defined index with index policy and platform authorization. |
| `TPM2_NV_ReadPublic` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Check public attributes and Name as write and lock state changes. |
| `TPM2_NV_Write` | Different | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Check partial updates and bounds on both. A separate oversized frame differs on Microsoft in TestNV. |
| `TPM2_NV_Increment` | Both | [TestNVCounterStateTrajectory](../../refsim/nv_state_test.go#L163) | Check the first two increments, written flag and Name. |
| `TPM2_NV_Extend` | Local | [TestNVSpecialBitsAndExtend](../../tpmsim/nv_special_test.go#L254) | Check digest extension for an NV extend index. |
| `TPM2_NV_SetBits` | Local | [TestNVSpecialBitsAndExtend](../../tpmsim/nv_special_test.go#L254) | Check bit accumulation on a bits index. |
| `TPM2_NV_WriteLock` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Check lock state and subsequent write refusal. |
| `TPM2_NV_Read` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L17) | Unwritten refusal, readback after partial writes and bounds. |
| `TPM2_NV_ReadLock` | Local | [TestNVLockReadAndWriteTemporary](../../tpmsim/nv_lock_test.go#L106) | Check temporary read locking. |
| `TPM2_NV_ChangeAuth` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Rotate an index credential under command policy. Check unchanged Name and contents and rejection of the old credential. [Normalization](../../refsim/nv_auth_normalization_test.go) also checks a padded replacement. |
| `TPM2_NV_Certify` | Local | [TestNVCertifyAttestations](../../tpmsim/nv_certify_test.go#L203) | Inspect signed NV evidence. |
