# Command parity evidence

Use this table to answer *what did we actually compare?* The [command directory](../tcg/commands.md) gives the profile, TCG Part 3 clause and implementation for the same rows. The [scope notes](README.md) explain profile limits and the [reference guide](../../refsim/README.md) gives the commands to reproduce a result.

See the [command inventory](command-inventory.md) for missing codes and the builds that advertise them.

All 96 platform commands have a case on both software references. 83 have matching outcomes for the stated checks and 13 have [documented differences](README.md#differences-by-command). The enrollment profile retains a separate NV write response. The counts apply to the tested builds and scenarios. The four optional commands have a separate [wolfTPM comparison](fwtpm.md) covering [ML-KEM](../architecture/mlkem.md#evidence) and [digest commands](../architecture/digest.md#evidence). The same peer exercises selected [ML-DSA-65](../architecture/mldsa.md) paths on existing commands. [OpenSSL quote verification](../../refsim/mldsa_openssl_test.go) checks signature interoperability. The platform counts include the disabled-issuer case for Sign.

The [parameter boundary comparison](../../refsim/parameter_end_test.go) also covers eight commands and a GetCapability control on both references. See the [fwTPM difference](fwtpm.md).

| Evidence | Meaning |
|---|---|
| Both | The named case runs on tpmsim, Microsoft and swtpm. The row identifies any steps limited to one engine. |
| Microsoft | The case runs on tpmsim and the Microsoft software TPM. |
| Different | The case runs on both references. The row or its linked comparison records a difference in a field, supported input or response code. |
| wolfTPM | The named case runs on tpmsim and the pinned fwTPM build. See linked results for differences. |
| Local | A Go test exercises this behavior. An independent TPM comparison is still open for this row. |

Each row names one primary test. A case may compare a return code, a host calculation, a public value or a later effect. Success applies only to the stated case. For example, an accepted protected command says nothing about every authorization combination. In migration tests the receiving device shares its public area and the sender returns the wrapped duplicate and encrypted seed. Each engine keeps its own storage keys, nonces and opaque contexts.

The following supplemental comparisons run on both reference engines. [TestStorageParentRole](../../refsim/parent_role_test.go) checks that ECC Create and Load reject a signing parent at handle 1 with `0x18A`. It retries with a storage parent and signs with the original key. The [local matrix](../../tpmsim/conformance/parent_role_test.go) also covers ML-KEM children. [TestObjectAuthSize](../../refsim/object_auth_size_test.go) checks the credential boundaries of CreatePrimary, Create and ObjectChangeAuth for SHA-256, including follow-up use of the original and reloaded objects. [TestPasswordNonceSize and TestPolicyParameterEnd](../../refsim/command_boundaries_test.go) check session selectors on HierarchyChangeAuth and surplus bytes on PolicyRestart, PolicyAuthValue, PolicyPassword, PolicyGetDigest, PolicyCommandCode and PolicyCpHash. The latter test reads the policy digest after each refusal.

Run `make test` for local checks and `make test-swtpm` for the full reference set. When a test moves, `make update-commands` refreshes the links. A reviewer must supply the scope and evidence for each new registry entry.

| Command | Evidence | Test | What the case checks |
|---|---|---|---|
| `TPM2_Startup` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Reset, second-start refusal and unchanged boot state. Restart and resume use swtpm only. |
| `TPM2_Shutdown` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | CLEAR then reset on both. STATE followed by CLEAR or STATE on swtpm. |
| `TPM2_SelfTest` | Both | [TestPlatformControlsSelfTest](../../refsim/platform_controls_test.go#L28) | Partial and full requests, GetTestResult and invalid input. The simulator models completion. |
| `TPM2_IncrementalSelfTest` | Different | [TestPlatformControlsIncrementalSelfTest](../../refsim/platform_controls_test.go#L61) | A SHA-256 request leaves different pending lists. After a full self-test each list is empty. |
| `TPM2_GetTestResult` | Both | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Protected response and authorization. |
| `TPM2_StartAuthSession` | Both | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Protected caller or TPM nonce and SHA-256 nonce length. |
| `TPM2_PolicyRestart` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Return a trial policy to the initial digest. |
| `TPM2_Create` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Create a migratable P-256 signing child with its policy bound to the receiving storage parent. |
| `TPM2_Load` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Load the original and the imported child and compare both Names to the original public area. |
| `TPM2_LoadExternal` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Load the destination RSA public area on a separate sender and compare its Name. Public keys only. |
| `TPM2_ReadPublic` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Match each primary Name before shutdown and again for restored objects on swtpm. |
| `TPM2_ActivateCredential` | Both | [TestFlowAgreement](../../refsim/flows_test.go#L253) | Check the recovered bytes from both host generators. TestDeviceMakeCredential also checks a TPM-generated credential. |
| `TPM2_MakeCredential` | Both | [TestDeviceMakeCredential](../../refsim/flows_test.go#L275) | Issue the command with an RSA EK and ECC target. Reject 33 bytes, then activate and compare 32 bytes. |
| `TPM2_Unseal` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Compare the application value, then require PCR_CHANGED after PCR 7 changes. |
| `TPM2_ObjectChangeAuth` | Both | [TestSealedObjectReauthorization](../../refsim/reauth_test.go#L14) | The loaded object keeps its credential. Only the reloaded private blob accepts the replacement. |
| `TPM2_Duplicate` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Reject the wrong destination. Transfer a P-256 child to the permitted RSA parent in both directions with each reference. |
| `TPM2_Import` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Reject a damaged duplicate. Load the valid one and verify a signature with the original public key. |
| `TPM2_RSA_Encrypt` | Both | [TestAsymmetricRSAInterop](../../refsim/asymmetric_test.go#L164) | RSA-OAEP with SHA-256 and SHA-384, host interoperability, TPM round trip and invalid ciphertext refusal. |
| `TPM2_RSA_Decrypt` | Both | [TestAsymmetricRSAInterop](../../refsim/asymmetric_test.go#L164) | RSA-OAEP with SHA-256 and SHA-384, host interoperability, TPM round trip and invalid ciphertext refusal. |
| `TPM2_ECDH_KeyGen` | Both | [TestAsymmetricECDHInterop](../../refsim/asymmetric_test.go#L290) | Compare shared points with the host and across the two TPM commands. Reject an invalid point. |
| `TPM2_ECDH_ZGen` | Both | [TestAsymmetricECDHInterop](../../refsim/asymmetric_test.go#L290) | Compare shared points with the host and across the two TPM commands. Reject an invalid point. |
| `TPM2_ECC_Parameters` | Different | [TestAsymmetricECCParameters](../../refsim/asymmetric_test.go#L462) | Check P-256 fields and unassigned curve refusal. Only the references return parameters for P-224. |
| `TPM2_Encapsulate` | wolfTPM | [TestFWTPM](../../refsim/fwtpm_test.go#L110) | [Exchange public keys and ciphertext in both directions](fwtpm.md). Check restricted-key refusal separately. |
| `TPM2_Decapsulate` | wolfTPM | [TestFWTPM](../../refsim/fwtpm_test.go#L110) | [Exchange public keys and ciphertext in both directions](fwtpm.md). Check restricted-key refusal separately. |
| `TPM2_Hash` | Both | [TestHashInputLimits](../../refsim/hash_limits_test.go#L14) | Check the advertised input limit, the first invalid parameter, NULL and owner retry. |
| `TPM2_HMAC` | Both | [TestStreamKeyedHashHMAC](../../refsim/streams_test.go#L107) | Compare the SHA-256 MAC with a host calculation and check the hash selector refusal. |
| `TPM2_GetRandom` | Both | [TestPlatformParameterProtection](../../refsim/command_sessions_test.go#L18) | Verify the protected response contains eight bytes. No randomness assessment. |
| `TPM2_StirRandom` | Both | [TestPlatformControlsStirRandom](../../refsim/platform_controls_test.go#L107) | Accept sampled inputs through 128 bytes, check GetRandom length and reject 129 bytes. |
| `TPM2_HMAC_Start` | Both | [TestStreamKeyedHashHMAC](../../refsim/streams_test.go#L107) | Compare streamed HMAC with the host, check the null ticket and refuse reuse of the completed handle. |
| `TPM2_HashSequenceStart` | Both | [TestStreamHashSequence](../../refsim/streams_test.go#L195) | Start a SHA-256 sequence, supply multiple chunks and check the final digest. |
| `TPM2_SequenceUpdate` | Both | [TestStreamHashSequence](../../refsim/streams_test.go#L195) | Reject an oversized update at parameter 1 and verify the digest after continuing. |
| `TPM2_SequenceComplete` | Both | [TestStreamHashSequence](../../refsim/streams_test.go#L195) | Compare the final digest with the host and the validation ticket with Hash on the same device. |
| `TPM2_EventSequenceComplete` | Both | [TestStreamEventSequence](../../refsim/streams_test.go#L368) | Verify per-bank event digests and PCR 16 after extension. Reject a hash sequence at handle 2. |
| `TPM2_Certify` | Both | [TestFlowAgreement](../../refsim/flows_test.go#L253) | Certify a key and verify the attestation signature per device. |
| `TPM2_CertifyCreation` | Both | [TestSignedEvidenceCertifyCreation](../../refsim/signed_evidence_test.go#L109) | Verify ECC and RSA signatures, creation fields and bad ticket refusal at parameter 4. |
| `TPM2_Quote` | Both | [TestFlowAgreement](../../refsim/flows_test.go#L253) | Verify the returned quote signature on each device. |
| `TPM2_GetSessionAuditDigest` | Both | [TestSignedEvidenceGetSessionAuditDigest](../../refsim/signed_evidence_test.go#L267) | Recompute the session digest on the host, verify the signature, check exclusivity and reject a non-audit session. |
| `TPM2_GetCommandAuditDigest` | Both | [TestCommandAuditDigestAndSignedReport](../../refsim/command_audit_test.go#L284) | Check the host-computed digest and signed report, then read the cleared digest. |
| `TPM2_GetTime` | Both | [TestSignedEvidenceGetTime](../../refsim/signed_evidence_test.go#L181) | Check signed time against ReadClock bounds, firmware fields and invalid authority refusal. |
| `TPM2_VerifySignature` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Verify the authority signature and use the owner ticket to approve a policy. |
| `TPM2_VerifyDigestSignature` | wolfTPM | [TestFWTPMDigest](../../refsim/fwtpm_digest_test.go#L18) | Match the fixed scheme and hash. Check the signing hash on non-NULL tickets and the short NULL form in real and trial policies. [Peer results](../architecture/digest.md#evidence). |
| `TPM2_Sign` | Different | [TestSignTicketHierarchy](../../refsim/hash_limits_test.go#L22) | The [ordinary signing flow](../../refsim/flows_test.go) agrees. Only tpmsim rejects an owner ticket while its [issuer is disabled](README.md#ticket-issuers). All accept it after re-enable. |
| `TPM2_SignDigest` | wolfTPM | [TestFWTPMDigest](../../refsim/fwtpm_digest_test.go#L18) | Use the fixed RSA or ECDSA scheme. Require a hash-check ticket for restricted signing. [Peer results](../architecture/digest.md#evidence). |
| `TPM2_SetCommandCodeAuditStatus` | Both | [TestCommandAuditCapabilityAndStatus](../../refsim/command_audit_test.go#L215) | Read the audit list after edits and verify the configuration command remains selected. |
| `TPM2_PCR_Extend` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | SHA-256 PCRs 7 and 16 agree on bytes. PCR 16 advances the counter only on platform and Microsoft. |
| `TPM2_PCR_Event` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Check PCR 16 value and counter delta (4 or 0). The typed client omits the returned digest list. |
| `TPM2_PCR_Read` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Compare selected bank, indices and digest order. Initial counters are 21 or 20. |
| `TPM2_PCR_Allocate` | Different | [TestBankAllocationResetActivation](../../refsim/bank_allocation_test.go#L201) | Remove two banks at reset. Disabled banks are absent or zero-masked. TestBankAllocationSHA256 checks the required bank. |
| `TPM2_PCR_Reset` | Different | [TestPCRStateWorkflow](../../refsim/pcr_state_test.go#L40) | Check PCR 16 clearing and counter delta (1 or 0). Refusing PCR 7 at locality zero preserves state. |
| `TPM2_PolicySigned` | Both | [TestSignedPolicyTicket](../../refsim/signed_policy_test.go#L93) | Check the nonce-bound authorization, digest and nonempty AUTH_SIGNED ticket. |
| `TPM2_PolicySecret` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Use endorsement authorization with a PCR assertion to release sealed data. Negative expiration tickets remain outside this profile. |
| `TPM2_PolicyTicket` | Both | [TestSignedPolicyTicket](../../refsim/signed_policy_test.go#L93) | Redeem a PolicySigned ticket on a fresh session. Changing it fails at parameter 5 without advancing the digest. |
| `TPM2_PolicyOR` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Trial branch-list digest from the zero base. |
| `TPM2_PolicyPCR` | Both | [TestMeasuredUnseal](../../refsim/reauth_test.go#L76) | Compare a real PCR 7 assertion to a host calculation. An intervening extend invalidates use. |
| `TPM2_PolicyLocality` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Compare the trial locality assertion digest. |
| `TPM2_PolicyNV` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L60) | Compare two NV bytes at offset 2. A mismatch preserves the digest. |
| `TPM2_PolicyCounterTimer` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L60) | Test equality and mismatch on the Safe flag in TPMS_TIME_INFO. |
| `TPM2_PolicyCommandCode` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Real conflict identifies parameter 1, retains the digest and permits a later assertion. |
| `TPM2_PolicyPhysicalPresence` | Different | [TestPolicyPresenceOnEngines](../../refsim/policy_presence_test.go#L57) | Compare trial and policy sessions. The Microsoft harness asserts presence, while tpmsim and swtpm refuse use. |
| `TPM2_PolicyCpHash` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Compare the SHA-256 digest and reject a subsequent Name hash without mutation. |
| `TPM2_PolicyNameHash` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Compare the real Name hash assertion digest. See PolicyTemplate for order-dependent behavior. |
| `TPM2_PolicyDuplicationSelect` | Both | [TestMigrationRoundTrip](../../refsim/migration_test.go#L17) | Pin the destination Name with includeObject clear. Enforce both Names on Duplicate. |
| `TPM2_PolicyAuthorize` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | A mismatched policy reference fails at parameter 4. Correct approval authorizes persistence. See [digest tickets](../architecture/digest.md#evidence) for the separate fwTPM comparison. |
| `TPM2_PolicyAuthValue` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Trial extension and successful real assertion after a refusal. [Lockout](../../refsim/protected_policy_lockout_test.go) also covers authorization with a protected credential. |
| `TPM2_PolicyPassword` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Check the digest operation shared with PolicyAuthValue. [Lockout](../../refsim/protected_policy_lockout_test.go) also checks password use during lockout. |
| `TPM2_PolicyGetDigest` | Both | [TestDifferentialPolicyState](../../refsim/policy_state_test.go#L208) | Read SHA-256 policy state after each step and after refusal. |
| `TPM2_PolicyNvWritten` | Both | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | Set the written assertion then reject the opposite value at parameter 1 without mutation. |
| `TPM2_PolicyTemplate` | Different | [TestPolicyRestrictions](../../refsim/restrictions_test.go#L10) | After NameHash, tpmsim and Microsoft reject Template. The tested swtpm accepts it and extends the digest. All reject the reverse order. |
| `TPM2_PolicyAuthorizeNV` | Both | [TestNVPolicyDecisions](../../refsim/nv_policy_test.go#L60) | Match an NV-stored SHA-256 policy. An unapproved session retains its previous digest. |
| `TPM2_CreatePrimary` | Both | [TestCreatePrimary](../../refsim/diff_test.go#L313) | Compare RSA and ECC EK creation data and creation hash. |
| `TPM2_HierarchyControl` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L13) | Disable owner primaries and restore owner access with platform authority. |
| `TPM2_SetPrimaryPolicy` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Install the signing authority policy for the owner and exercise it with EvictControl. |
| `TPM2_Clear` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L13) | Verify owner NV removal and rejection of the old owner credential. |
| `TPM2_ClearControl` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L13) | Disable Clear, check refusal and retained NV state, then allow Clear. [Permanent flags](../../refsim/permanent_flags_test.go) checks the wire bit independently of lockout. |
| `TPM2_HierarchyChangeAuth` | Both | [TestHierarchyLifecycle](../../refsim/hierarchy_test.go#L13) | Replace the owner credential and require it for the next authorized operation. |
| `TPM2_DictionaryAttackLockReset` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Reset the counter and read the NV index with the new credential after lockout. |
| `TPM2_DictionaryAttackParameters` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Read back limits and failure counts through lockout. Elapsed recovery uses separate local clock tests. |
| `TPM2_ContextSave` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Save policy, ordinary and stClear contexts before power transitions. |
| `TPM2_ContextLoad` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Check reset invalidation on both. Verify selective survival, policy digest, stale PCR assertion refusal and object Names with swtpm. |
| `TPM2_FlushContext` | Both | [TestContextCommandsRejectSessions](../../refsim/command_sessions_test.go#L190) | A refused session-tagged flush preserves the object. After a valid flush ReadPublic reports REFERENCE_H0. |
| `TPM2_EvictControl` | Both | [TestApprovedOwnerPolicy](../../refsim/owner_policy_test.go#L19) | Persist with an approved policy. Check session reset, occupied slot refusal, survival after flush and removal. |
| `TPM2_ReadClock` | Both | [TestLifecycleParity](../../refsim/lifecycle_test.go#L21) | Check Safe, resetCount and restartCount. Elapsed milliseconds vary by device. |
| `TPM2_ClockSet` | Both | [TestPlatformControlsClockSet](../../refsim/platform_controls_test.go#L136) | Check forward movement, lower bound and handle selection. Refused changes preserve monotonicity. |
| `TPM2_ClockRateAdjust` | Both | [TestPlatformControlsClockRateAdjust](../../refsim/platform_controls_test.go#L174) | Check adjustment codes, invalid rate and authority, and monotonic clock readings. No drift measurement. |
| `TPM2_GetCapability` | Different | [TestCommandAttributeParity](../../refsim/command_attributes_test.go#L93) | Compare all 96 platform attribute words across different command inventories. See [framing](../../refsim/capability_parameter_end_test.go), [fixed properties](../../refsim/diff_test.go) and [NV inventory](README.md#nv-handle-visibility). |
| `TPM2_TestParms` | Different | [TestPlatformControlsTestParms](../../refsim/platform_controls_test.go#L205) | Compare RSA sizes and P-224 support. Check common RSA-2048, P-256 and invalid type cases. |
| `TPM2_NV_DefineSpace` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L15) | Define an ordinary index and inspect its initial public area. [Canonical credentials](../../refsim/nv_auth_normalization_test.go) and [property counts](../../refsim/variable_nv_inventory_test.go) are checked separately. |
| `TPM2_NV_UndefineSpace` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L15) | Verify that public lookup fails after removal. |
| `TPM2_NV_UndefineSpaceSpecial` | Both | [TestPlatformPolicyDelete](../../refsim/hierarchy_test.go#L106) | Refuse ordinary deletion, then remove a platform-defined index with index policy and platform authorization. |
| `TPM2_NV_ReadPublic` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L15) | Check public attributes and Name as write and lock state changes. |
| `TPM2_NV_Write` | Different | [TestNVWriteBoundary](../../refsim/nv_state_test.go#L271) | All three agree at 1,024 and 1,025 bytes on platform. TestNV pins the enrollment VALUE exception against Microsoft. See [first partial write](README.md#first-partial-nv-write) for the allowed fill difference. |
| `TPM2_NV_Increment` | Both | [TestNVCounterStateTrajectory](../../refsim/nv_state_test.go#L160) | Check the first two increments, written flag and Name. |
| `TPM2_NV_Extend` | Both | [TestNVOperationsExtend](../../refsim/nv_operations_test.go#L61) | Check digest, WRITTEN and Name after extension and unchanged state after a surplus parameter. |
| `TPM2_NV_SetBits` | Both | [TestNVOperationsSetBits](../../refsim/nv_operations_test.go#L119) | Check big-endian OR, Name transitions and truncated input refusal. |
| `TPM2_NV_WriteLock` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L15) | Check lock state and subsequent write refusal. |
| `TPM2_NV_GlobalWriteLock` | Both | [TestNVGlobalWriteLock](../../refsim/nv_global_test.go#L83) | Check locks and subsequent writes on participating and unaffected indices. |
| `TPM2_NV_Read` | Both | [TestNVStateTrajectory](../../refsim/nv_state_test.go#L15) | Unwritten refusal, readback after partial writes and bounds. |
| `TPM2_NV_ReadLock` | Both | [TestNVOperationsReadLock](../../refsim/nv_operations_test.go#L175) | Check lock state, Name, refused read, repeated lock and missing READ_STCLEAR refusal. |
| `TPM2_NV_ChangeAuth` | Both | [TestNVAuthorizationLifecycle](../../refsim/lockout_test.go#L15) | Rotate an index credential under command policy. Check unchanged Name and contents and rejection of the old credential. [Normalization](../../refsim/nv_auth_normalization_test.go) also checks a padded replacement. |
| `TPM2_NV_Certify` | Both | [TestNVOperationsCertify](../../refsim/nv_operations_test.go#L257) | Verify ECC and RSA signatures over a range and a whole-index digest, the index Name and uninitialized refusal. |
