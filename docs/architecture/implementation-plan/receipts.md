# Execution receipts

The integrator reviewed each implementation locally. Pi used Fireworks DeepSeek Flash 1214 for the worker patches. Identifiers are prefixes of SHA-256 digests of the input manifest and changed-file map. These identifiers refer to review snapshots. No commit was created. Compute each digest from a sorted JSON object of relative paths and lowercase SHA-256 file hashes, using Python json.dumps with sort_keys enabled and its default separators. The integration row F includes adjustments to worker patches. Later snapshots include generated command links.

| Step | Input | Change | Files | Result |
|---|---|---|---|---|
| B | `c7968a9439c9` | — | 0 | Verified the planning digest and saved synthetic v2, v3 and v4 compatibility fixtures. Pure Go, native comparisons, vet and both race suites passed. |
| F1 | `c7968a9439c9` | `6e525c78b20c` | 4 | Protected policy reads now honor credential lockout. Verified both thresholds, administrative recovery, noDA and policy-only controls. |
| F2 | `c7968a9439c9` | `cd1fe623d9c7` | 3 | Verified explicit clear-disable and lockout masks against capability responses and detached inspection. |
| F3 | `c7968a9439c9` | `8617f54894dd` | 4 | Definition and rotation now store the same canonical NV authValue. Verified password use, response authentication and file reopen. |
| F4 | `819c61456e56` | `043eeca78d2c` | 3 | Counts follow defined indices including unwritten counters. The separate visibility comparison records a pre-existing engine difference. |
| F5 | `c7968a9439c9` | `de195cbf49a8` | 3 | Extra parameters now produce SIZE while incorrect frame length still produces COMMAND_SIZE. Both profiles exercised. |
| F | `c7968a9439c9` | `4d9c91e6906c` | 17 | Integrated the five fixes. Kept lockout on the state owner, narrowed policy checks and simplified permanent bit assembly. |
| N | `18351c353d7a` | `2eefd849fff1` | 31 | Store owns index inventory and counter history. The index applies data, written and lock transitions. The coordinator records one effect. Added a comparison for disabled-owner enumeration. |
| D | `97d17a232bf3` | `05c9ae27b5ad` | 13 | Credential accounting belongs to DA state. Auth selection and session error mapping stay at the command boundary. All three baseline images reopened without drift. |
| P | `2cf6f8f100c7` | `63ae154b4ffe` | 19 | Active PCR measurements and generation move together. Persistent allocation retains its original lifetime. |
| O | `f28cedd30500` | `1315447875cd` | 20 | Transient object and sequence slots share an owner. Persistent membership remains separate. |
| S | `d6300b960e14` | `046349c7d05a` | 21 | Loaded session membership is separate from saved context reservations. Both participate in allocation. |
| H | `580a37fa4365` | `9c29018670e4` | 9 | Hierarchy policy and switch mutations respect persistent and startup lifetimes. The command still coordinates flushes. |
| T | `336718ff11ae` | `bbe7ce685f5c` | 5 | Elapsed-time adjustment and carry are local to the clock owner. Sampling and distributing time remain device work. |
| V | `54891127a6bd` | `e959f7ea556c` | 28 | Trace effects and lifetimes belong to observation. State resolution and complete captures remain synchronized by the device. |
| C | `a37b812f03da` | `697e064275e6` | 10 | Reviewed parameter completion across all 92 actions and compared advertised command attributes by code on both references. |
| Z | `3b7e9510309e` | `39cd93f89b09` | 8 | Integrated documentation and verified the full checkout against the accepted source. |

## Corrections on the same fixtures

Each new case ran against its own unmodified input and the worker patch. The simulator failed the original check and passed the corrected check. Native comparisons ran with Microsoft and swtpm enabled. See the [reproduction command](../../../refsim/README.md#state-and-command-boundaries).

| Task | Test | Original | Corrected |
|---|---|---|---|
| F1 | `TestProtectedPolicyLockout` | Reproduced | Passed |
| F2 | `TestPermanentFlags` | Reproduced | Passed |
| F3 | `TestNVAuthNormalization` | Reproduced | Passed |
| F4 | `TestVariableNVInventory` | Reproduced | Passed |
| F5 | `TestCapabilityParameterEnd` | Reproduced | Passed |

## Integration checks

Fresh runs with GOWORK disabled. Core and viewer use CGO disabled. Native comparisons and race tests use CGO enabled. Commands are in the [execution plan](README.md).

| Step | Pure Go | Native references | Additional verification |
|---|---|---|---|
| B | Passed | Microsoft and swtpm passed | Vet and race |
| F | Passed | Microsoft and swtpm passed | Directory and evidence |
| N | Passed | At next joint check | Directory and evidence |
| D | Passed | Microsoft and swtpm passed | v2–v4 fixtures |
| P | Passed | Microsoft and swtpm passed | Directory and evidence |
| O | Passed | At next joint check | Directory and evidence |
| S | Passed | Microsoft and swtpm passed | Directory and evidence |
| H | Passed | At next joint check | Directory and evidence |
| T | Passed | Microsoft and swtpm passed | Directory and evidence |
| V | Passed | At next joint check | Vet and race |
| C | Passed | Microsoft and swtpm passed | Directory and evidence |
| Z | Passed | Microsoft and swtpm passed | Vet, race and v2–v4 fixtures |

## Reviewed changes by step

Each step is relative to its input. F is the combined correction patch. Z covers final documentation and verification. The Z digest and count exclude this receipt, the dispatch board and the review sign-off to avoid self-reference. The paths below include those files.

### F1

- `refsim/` [protected_policy_lockout_test.go](../../../refsim/protected_policy_lockout_test.go)
- `tpmsim/` [authorization.go](../../../tpmsim/authorization.go), [protected_policy_lockout_test.go](../../../tpmsim/protected_policy_lockout_test.go), [session_protection.go](../../../tpmsim/session_protection.go)

### F2

- `refsim/` [permanent_flags_test.go](../../../refsim/permanent_flags_test.go)
- `tpmsim/` [capability.go](../../../tpmsim/capability.go), [permanent_flags_test.go](../../../tpmsim/permanent_flags_test.go)

### F3

- `refsim/` [nv_auth_normalization_test.go](../../../refsim/nv_auth_normalization_test.go)
- `tpmsim/` [change_auth.go](../../../tpmsim/change_auth.go), [nv.go](../../../tpmsim/nv.go), [nv_auth_normalization_test.go](../../../tpmsim/nv_auth_normalization_test.go)

### F4

- `refsim/` [variable_nv_inventory_test.go](../../../refsim/variable_nv_inventory_test.go)
- `tpmsim/` [capability.go](../../../tpmsim/capability.go), [variable_nv_inventory_test.go](../../../tpmsim/variable_nv_inventory_test.go)

### F5

- `refsim/` [capability_parameter_end_test.go](../../../refsim/capability_parameter_end_test.go)
- `tpmsim/` [capability_cmds.go](../../../tpmsim/capability_cmds.go), [capability_parameter_end_test.go](../../../tpmsim/capability_parameter_end_test.go)

### F

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `refsim/` [capability_parameter_end_test.go](../../../refsim/capability_parameter_end_test.go), [nv_auth_normalization_test.go](../../../refsim/nv_auth_normalization_test.go), [permanent_flags_test.go](../../../refsim/permanent_flags_test.go), [protected_policy_lockout_test.go](../../../refsim/protected_policy_lockout_test.go), [variable_nv_inventory_test.go](../../../refsim/variable_nv_inventory_test.go)
- `tpmsim/` [authorization.go](../../../tpmsim/authorization.go), [capability.go](../../../tpmsim/capability.go), [capability_cmds.go](../../../tpmsim/capability_cmds.go), [capability_parameter_end_test.go](../../../tpmsim/capability_parameter_end_test.go), [change_auth.go](../../../tpmsim/change_auth.go), [nv.go](../../../tpmsim/nv.go), [nv_auth_normalization_test.go](../../../tpmsim/nv_auth_normalization_test.go), [permanent_flags_test.go](../../../tpmsim/permanent_flags_test.go), [protected_policy_lockout_test.go](../../../tpmsim/protected_policy_lockout_test.go), [session_protection.go](../../../tpmsim/session_protection.go), [variable_nv_inventory_test.go](../../../tpmsim/variable_nv_inventory_test.go)

### N

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `refsim/` [nv_visibility_test.go](../../../refsim/nv_visibility_test.go)
- `tpmsim/` [authorization.go](../../../tpmsim/authorization.go), [capability.go](../../../tpmsim/capability.go), [change_auth.go](../../../tpmsim/change_auth.go), [clear.go](../../../tpmsim/clear.go), [device.go](../../../tpmsim/device.go), [ek.go](../../../tpmsim/ek.go), [inspect.go](../../../tpmsim/inspect.go), [manufacture.go](../../../tpmsim/manufacture.go), [nv.go](../../../tpmsim/nv.go), [nv_auth_normalization_test.go](../../../tpmsim/nv_auth_normalization_test.go), [nv_certify.go](../../../tpmsim/nv_certify.go), [nv_certify_test.go](../../../tpmsim/nv_certify_test.go), [nv_lock.go](../../../tpmsim/nv_lock.go), [nv_lock_test.go](../../../tpmsim/nv_lock_test.go), [nv_special.go](../../../tpmsim/nv_special.go), [nv_special_test.go](../../../tpmsim/nv_special_test.go), [nv_store.go](../../../tpmsim/nv_store.go), [nv_store_test.go](../../../tpmsim/nv_store_test.go), [permanent_flags_test.go](../../../tpmsim/permanent_flags_test.go), [policy_assert.go](../../../tpmsim/policy_assert.go), [policy_nv.go](../../../tpmsim/policy_nv.go), [protected_policy_lockout_test.go](../../../tpmsim/protected_policy_lockout_test.go), [resources.go](../../../tpmsim/resources.go), [resume_context_test.go](../../../tpmsim/resume_context_test.go), [resume_test.go](../../../tpmsim/resume_test.go), [session.go](../../../tpmsim/session.go), [startup.go](../../../tpmsim/startup.go), [state_image.go](../../../tpmsim/state_image.go), [variable_nv_inventory_test.go](../../../tpmsim/variable_nv_inventory_test.go)

### D

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `tpmsim/` [admin.go](../../../tpmsim/admin.go), [authority_lifetime_test.go](../../../tpmsim/authority_lifetime_test.go), [authorization.go](../../../tpmsim/authorization.go), [capability.go](../../../tpmsim/capability.go), [da_parameters.go](../../../tpmsim/da_parameters.go), [da_parameters_test.go](../../../tpmsim/da_parameters_test.go), [dictionary_attack.go](../../../tpmsim/dictionary_attack.go), [dictionary_attack_test.go](../../../tpmsim/dictionary_attack_test.go), [hierarchy_test.go](../../../tpmsim/hierarchy_test.go), [inspect.go](../../../tpmsim/inspect.go), [startup.go](../../../tpmsim/startup.go), [state_image.go](../../../tpmsim/state_image.go)

### P

- `tpmsim/` [attest.go](../../../tpmsim/attest.go), [authorization.go](../../../tpmsim/authorization.go), [boot_policy.go](../../../tpmsim/boot_policy.go), [capability.go](../../../tpmsim/capability.go), [clear.go](../../../tpmsim/clear.go), [device.go](../../../tpmsim/device.go), [inspect.go](../../../tpmsim/inspect.go), [objects.go](../../../tpmsim/objects.go), [pcr.go](../../../tpmsim/pcr.go), [pcr_allocate.go](../../../tpmsim/pcr_allocate.go), [pcr_allocate_test.go](../../../tpmsim/pcr_allocate_test.go), [pcr_cmds.go](../../../tpmsim/pcr_cmds.go), [pcr_event.go](../../../tpmsim/pcr_event.go), [pcr_state_test.go](../../../tpmsim/pcr_state_test.go), [resume.go](../../../tpmsim/resume.go), [resume_context_test.go](../../../tpmsim/resume_context_test.go), [resume_test.go](../../../tpmsim/resume_test.go), [sequences.go](../../../tpmsim/sequences.go), [startup.go](../../../tpmsim/startup.go)

### O

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `tpmsim/` [authorization.go](../../../tpmsim/authorization.go), [capability.go](../../../tpmsim/capability.go), [context.go](../../../tpmsim/context.go), [context_test.go](../../../tpmsim/context_test.go), [device.go](../../../tpmsim/device.go), [evict_test.go](../../../tpmsim/evict_test.go), [external.go](../../../tpmsim/external.go), [hierarchy.go](../../../tpmsim/hierarchy.go), [hierarchy_test.go](../../../tpmsim/hierarchy_test.go), [inspect.go](../../../tpmsim/inspect.go), [object_slots.go](../../../tpmsim/object_slots.go), [object_slots_test.go](../../../tpmsim/object_slots_test.go), [objects.go](../../../tpmsim/objects.go), [persistent_test.go](../../../tpmsim/persistent_test.go), [resume.go](../../../tpmsim/resume.go), [resume_context_test.go](../../../tpmsim/resume_context_test.go), [resume_test.go](../../../tpmsim/resume_test.go), [sequences.go](../../../tpmsim/sequences.go), [startup.go](../../../tpmsim/startup.go)

### S

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `tpmsim/` [audit_session.go](../../../tpmsim/audit_session.go), [authorization.go](../../../tpmsim/authorization.go), [boot_policy.go](../../../tpmsim/boot_policy.go), [capability.go](../../../tpmsim/capability.go), [context.go](../../../tpmsim/context.go), [context_test.go](../../../tpmsim/context_test.go), [device.go](../../../tpmsim/device.go), [inspect.go](../../../tpmsim/inspect.go), [objects.go](../../../tpmsim/objects.go), [policy_nv.go](../../../tpmsim/policy_nv.go), [response.go](../../../tpmsim/response.go), [resume.go](../../../tpmsim/resume.go), [resume_test.go](../../../tpmsim/resume_test.go), [session.go](../../../tpmsim/session.go), [session_cmds.go](../../../tpmsim/session_cmds.go), [session_protection.go](../../../tpmsim/session_protection.go), [session_slots.go](../../../tpmsim/session_slots.go), [session_slots_test.go](../../../tpmsim/session_slots_test.go), [startup.go](../../../tpmsim/startup.go), [trace_effects.go](../../../tpmsim/trace_effects.go)

### H

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `tpmsim/` [capability.go](../../../tpmsim/capability.go), [clear.go](../../../tpmsim/clear.go), [context.go](../../../tpmsim/context.go), [hierarchy.go](../../../tpmsim/hierarchy.go), [hierarchy_test.go](../../../tpmsim/hierarchy_test.go), [inspect.go](../../../tpmsim/inspect.go), [resources.go](../../../tpmsim/resources.go), [session_slots_test.go](../../../tpmsim/session_slots_test.go)

### T

- `docs/conformance/` [parity.md](../../../docs/conformance/parity.md)
- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `tpmsim/` [clock_control.go](../../../tpmsim/clock_control.go), [clock_control_test.go](../../../tpmsim/clock_control_test.go), [startup.go](../../../tpmsim/startup.go)

### V

- `tpmsim/` [admin.go](../../../tpmsim/admin.go), [boot_policy.go](../../../tpmsim/boot_policy.go), [clear.go](../../../tpmsim/clear.go), [context.go](../../../tpmsim/context.go), [dispatch.go](../../../tpmsim/dispatch.go), [evict.go](../../../tpmsim/evict.go), [evict_test.go](../../../tpmsim/evict_test.go), [external.go](../../../tpmsim/external.go), [fault.go](../../../tpmsim/fault.go), [hierarchy.go](../../../tpmsim/hierarchy.go), [inspect.go](../../../tpmsim/inspect.go), [nv.go](../../../tpmsim/nv.go), [nv_lock.go](../../../tpmsim/nv_lock.go), [objects.go](../../../tpmsim/objects.go), [observation_test.go](../../../tpmsim/observation_test.go), [pcr.go](../../../tpmsim/pcr.go), [persistent.go](../../../tpmsim/persistent.go), [policy_assert.go](../../../tpmsim/policy_assert.go), [policy_duplication.go](../../../tpmsim/policy_duplication.go), [policy_nv.go](../../../tpmsim/policy_nv.go), [policy_or.go](../../../tpmsim/policy_or.go), [policy_signed.go](../../../tpmsim/policy_signed.go), [response.go](../../../tpmsim/response.go), [sequences.go](../../../tpmsim/sequences.go), [session.go](../../../tpmsim/session.go), [session_cmds.go](../../../tpmsim/session_cmds.go), [trace.go](../../../tpmsim/trace.go), [trace_effects.go](../../../tpmsim/trace_effects.go)

### C

- `docs/tcg/` [commands.md](../../../docs/tcg/commands.md)
- `refsim/` [command_attributes_test.go](../../../refsim/command_attributes_test.go)
- `tpmsim/` [change_auth.go](../../../tpmsim/change_auth.go), [context.go](../../../tpmsim/context.go), [external.go](../../../tpmsim/external.go), [nv.go](../../../tpmsim/nv.go), [nv_special.go](../../../tpmsim/nv_special.go), [policy_nv.go](../../../tpmsim/policy_nv.go), [session_protection.go](../../../tpmsim/session_protection.go), [test_parms.go](../../../tpmsim/test_parms.go)

### Z

- `docs/architecture/` [README.md](../../../docs/architecture/README.md), [ownership.md](../../../docs/architecture/ownership.md)
- `docs/architecture/implementation-plan/` [README.md](../../../docs/architecture/implementation-plan/README.md), [actions.md](../../../docs/architecture/implementation-plan/actions.md), [disposition.md](../../../docs/architecture/implementation-plan/disposition.md), [receipts.md](../../../docs/architecture/implementation-plan/receipts.md), [review.md](../../../docs/architecture/implementation-plan/review.md)
- `docs/conformance/` [README.md](../../../docs/conformance/README.md), [parity.md](../../../docs/conformance/parity.md)
- `docs/tcg/` [working-guide.md](../../../docs/tcg/working-guide.md)
- `refsim/` [README.md](../../../refsim/README.md)

## Focused reference run

With swtpm enabled, all five correction groups and the NV visibility case reported passing subtests on platform, Microsoft and swtpm. The platform advertised 92 command attributes. All 92 full words appeared unchanged in both references. The engine builds used here advertised 114 words on Microsoft (including a vendor command) and 110 on swtpm. The [test](../../../refsim/command_attributes_test.go) checks the subset and paginates by command code including the vendor bit. Reference counts can change across builds.

The named hierarchy, migration and lifecycle groups also ran with all engines. Their individual scenarios have the [coverage limits](../../conformance/parity.md) listed per command. TestPlatformParameterProtection uses platform and Microsoft only. No filtered group was skipped. The [fixture checks](README.md#b--freeze-and-verify) compared the public NV Names, counter value, DA settings and failure counts after opening the three pre-change images. The [review](review.md#execution-review) records the remaining difference.
