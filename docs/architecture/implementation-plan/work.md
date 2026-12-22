# Implementation work orders

[Dispatch board and checks](README.md) · [Receiver and handler inventory](inventory.md) · [Review record](review.md)

All filenames without a directory are relative to `tpmsim/`. New test names below are deliverables. Tests under `refsim/` use [stateEngines and stateEngine](../../../refsim/swtpm_test.go) with a fresh device per case. Use ordinary go-tpm commands where possible. For framing cases send a complete synthetic frame. Compare stable fields, full response codes and the next observable state. Never compare independently generated keys or random nonces byte for byte.

## Corrections

Use exactly the listed production files. For each F task add two matching test files named `tpmsim/<stem>_test.go` and `refsim/<stem>_test.go`. Use the test name in the heading in both modules. Put named tests in the root package of each module. Keep fixture helpers private to the task by prefixing names with its stem in Go camel case. Run the following from the root, replacing the test name for the assigned row.

```sh
set -e
export GOWORK=off
caseName=TestProtectedPolicyLockout
CGO_ENABLED=0 go -C tpmsim test -count=1 -v -run "^${caseName}$" .
CGO_ENABLED=1 TPMSIM_SWTPM=1 go -C refsim test -count=1 -v -run "^${caseName}$" .
```

Show the baseline divergence first. Preserve existing compatibility exceptions in [scope](../../conformance/README.md). The platform profile is the comparison target. F1, F2 and F4 are platform-specific. Apply F3 and F5 to both profiles because the same command paths implement them. Add local enrollment controls. Keep the existing enrollment DA countdown and property defaults. Do not silently rewrite old image credentials.

### F1 · TestProtectedPolicyLockout

**Files** — `authorization.go`, `session_protection.go`, stem `protected_policy_lockout`.

Use [the authorization lifecycle](../../../refsim/lockout_test.go) as the fixture model. A protected index permits direct and policy reads. With a valid credential both paths work before lockout. With a zero threshold both direct and PolicyAuthValue reads must return `TPM_RC_LOCKOUT`. Repeat at a positive threshold reached through ordinary failed authorization. A locked refusal must leave the count and data unchanged. Restore ordinary access through the administrative recovery path with a positive threshold.

Extract the lockout decision from direct role eligibility. Apply it when a credential is actually used, including PolicyPassword and PolicyAuthValue, preserving the existing policy assertion and binding decisions. Keep policy-only, noDA, trial-session and separate lockoutAuth behavior. Test each as a control, including a correct policy-only read during ordinary lockout. Keep binding and session key derivation unchanged. For policy paths beyond the original reproduction, pin the engine observations before changing expectations.

### F2 · TestPermanentFlags

**Files** — `capability.go`, stem `permanent_flags`.

Use explicit masks for `TPM_PT_PERMANENT` following [Part 2 §8.6, Table 40](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=108). Preserve existing bits 0–2. Toggle ClearControl both ways and independently enter and leave lockout. Assert the corresponding bit deltas `0x100` and `0x200`, both flags together, and zero reserved bits 3–7. Compare local inspection with the wire values. Mask unrelated engine-specific fields such as generatedEPS. Leave other startup properties alone.

### F3 · TestNVAuthNormalization

**Files** — `nv.go`, `change_auth.go`, stem `nv_auth_normalization`.

Give definition and change one private NV authValue normalization function. Trim trailing zero bytes before the existing digest-size check and store a detached canonical value. Preserve leading and interior zeros, empty values, response authorization, wire limits and the original parameter selector for each command. Exercise definition in both local profiles and policy-authorized rotation in platform using the same padded value. The enrollment control uses direct read authorization. The canonical credential must work without incrementing failedTries. Check an over-limit nonzero value, an ordinary unpadded control, unchanged data and public Name after rotation, and the newly saved image after reopen. Only local tests exercise host images. Keep existing images readable without changing the loader.

### F4 · TestVariableNVInventory

**Files** — `capability.go` after F2, stem `variable_nv_inventory`.

Derive `TPM_PT_HR_NV_INDEX` and `TPM_PT_NV_COUNTERS` from defined indices and the counter type. Include unwritten indices. Count each definition once. Preserve handle pagination and hierarchy visibility rules for handle enumeration. Start from each engine's own baseline because manufactured certificate indices can differ. Define an ordinary index, define a counter, increment, delete the counter, delete the ordinary index. Expected deltas in that order are `(+1,0)`, `(+2,+1)`, `(+2,+1)`, `(+1,0)`, `(0,0)`. Cross-check the local inventory including manufactured entries. A refused duplicate definition leaves counts unchanged. Leave capacity estimates unchanged.

### F5 · TestCapabilityParameterEnd

**Files** — `capability_cmds.go`, stem `capability_parameter_end`.

Use `c.endParameters()` after the three GetCapability fields. The normal request succeeds. One extra parameter byte with a matching header size gives `TPM_RC_SIZE` (0x095) on both references. A mismatched frame length stays on the dispatcher's `TPM_RC_COMMAND_SIZE` (0x142) path locally. Preserve the first truncation error and the [empty session difference](../../../refsim/diff_test.go). Use ReadClock and GetTestResult as platform controls. The enrollment control covers GetCapability alone. Leave other trailing-byte cases for the C review.

## Structural work

For each task the production scope starts with the named files. The [inventory](inventory.md) identifies every targeted receiver. Additional edits are limited to direct callers, initialization, restore, inspection and tests affected by that specific field or signature. List these paths before editing. A new private owner may live in the named new file. Keep direct field writes inside the owner after construction, except explicit image reconstruction and documented lifecycle replacement. Preserve serialization field names, sizes and version selection. No new lock, background worker, engine dependency, exported type, device back-pointer or broad interface.

Before moving code, run the existing named checks and add missing cases below. Afterward rerun them and the [worker checks](README.md#acceptance-between-tasks). A change in the observed result during an ownership move is a regression until separately resolved.

### N · NV index and inventory

**Start in** `device.go`, `nv.go`, `nv_lock.go`, `nv_special.go`, new `nv_store.go`. Follow [the ownership example](../ownership.md#worked-example--an-nv-write) and [the distinct access rules](../../tcg/working-guide.md#what-makes-an-nv-index-writable).

1. Give `nvArea` local byte and written-state updates, local lock transitions and direction-specific permission evaluation. Resolve the authorizing handle, policy outcome, profile and error positions in command code. Keep one command-facing observation point for writes.
2. Place the map and counter high-water mark together in a private `nvStore` held by persistent state. Give it lookup, definition, removal, counts, startup clearing and counter advancement. Keep target selection for Clear with its coordinator. Preserve EK manufacture, command-local substitution and state image validation. Move F4's counting logic into the store.
3. Preserve access/type check order. A successful increment updates the index and maximum before reporting one write. First writes, subsequent writes, refusals, reset of CLEAR_STCLEAR and image restoration must all preserve appropriate Name and WRITTEN semantics. Keep restore and manufacture silent.

**Proof** — exercise all four write paths with tracing on and off, failed range and locked operations, maximum overflow, deletion followed by save/reopen and a fresh counter, plus the [NV reference cases](../../../refsim/nv_state_test.go). Rerun F1, F3 and F4.

### D · Dictionary attack state

**Start in** `dictionary_attack.go`, `da_parameters.go`, `admin.go`, `authorization.go`, `startup.go`, `state_image.go`. Keep the persistent image's `DA` and `DAConfig` shapes. Resolve limits on `daParameters`. Give `daState` failure accounting, elapsed recovery, threshold recomputation and reset with explicit limits and profile behavior. The coordinator stores replacement parameters and passes old and new limits. Authorization selects credential eligibility and maps outcome to the exact session refusal. Avoid reading clocks inside the state owner.

**Proof** — rerun F1, F2, [threshold and image cases](../../../tpmsim/da_parameters_test.go) and [partial recovery](../../../tpmsim/authority_lifetime_test.go). Cover zero threshold, zero interval, separate recovery disablement, changing limits while locked, simulated time and an older locked image. Confirm each elapsed interval is applied once.

**Pilot gate** — accept N+D only after the combined reference runs, both profiles, image compatibility and trace observations agree. Confirm the new owners can be unit-tested without constructing a TPM. Stop and review if they require a device back-pointer.

### P · PCR banks and generation

**Start in** `device.go`, `pcr.go`, `pcr_cmds.go`, `pcr_event.go`, `pcr_allocate.go`, `sequences.go`, `startup.go`, `resume.go`. Group active banks and generation in startup-owned `pcrState`. Keep pending allocation persistent. Centralize lookup, extension and reset. The handler validates all operands and locality before any bank changes. Return public bank/index results for observation. Preserve order and per-operation generation deltas, including Clear, null handles, inactive banks and resume.

**Proof** — [PCR trajectory](../../../refsim/pcr_state_test.go), allocation, event sequence completion, PolicyPCR invalidation and restart/resume. Assert each changed bank and index and absence of partial extension on a later invalid input. Preserve documented engine-specific counter differences.

### O · Object and sequence slots

**Start in** `objects.go`, `sequences.go`, `context.go`, `persistent.go`, `evict.go`, `hierarchy.go`, new `object_slots.go`. Give startup-owned transient slots allocation, installation, lookup and removal for keys and sequences. Keep persistent objects in persistent state. Resolve the handle namespace and parent in the coordinator. Keep durable restore separate from transient installation. Return removed resources for observation, preserving their old lifetime. A restored instance receives a fresh lifetime when observed.

**Proof** — share capacity between sequences and keys, exercise full capacity, failed load, flush/reuse, hierarchy disable, context reload, eviction and image reopen. Assert persistent handles do not consume transient slots. Run [context tests](../../../tpmsim/context_test.go) and the [migration round trip](../../../refsim/migration_test.go).

### S · Session slots and contexts

**Start in** `session.go`, `session_start.go`, `authorization.go`, `context.go`, `response.go`, `audit_session.go`, new `session_slots.go`. Give session slots loaded membership, handle range and allocation. Consult saved reservations explicitly from the existing context state. Preserve its separate lifetime. Keep policy restriction reset on the session. Command processing owns nonce generation, verification, audit order and response credentials.

**Proof** — mixed HMAC/policy slots, saved reservation, context gap, resume, consumed session, trial restriction, failed authorization and nonce failure. Compare loaded and active capabilities before and after each transition. Rerun F1, [lifecycle](../../../refsim/lifecycle_test.go) and [protected sessions](../../../refsim/command_sessions_test.go).

### H · Hierarchy transitions

**Start in** `hierarchy.go`, `clear.go`, `resources.go`, `startup.go`. Put persistent authorization, policy and clear-control values on `hierarchyState`. Put enable switches and platform values on the existing startup hierarchy type. Select authority, prepare replacement material and coordinate object flushing in the handler. Keep hierarchy proof material private to its existing lifetime. Preserve special handling of provisioned indices.

**Proof** — [hierarchy lifecycle](../../../refsim/hierarchy_test.go), owner, endorsement, platform and platform NV enablement, disable-and-flush, failed entropy during Clear, reset versus resume and credential rotation. Compare F2 flags and inspection after each switch.

### T · Clock and elapsed time

**Start in** `clock_control.go`, `startup.go`, `device.go`, `fault.go`. Move rate adjustment and fractional carry onto lifecycle state. Keep persistent Clock, elapsed Time, monotonic session time and host trace timing distinct. The device samples the host clock and distributes elapsed time once. Preserve ordering relative to faults, DA and policy expiry. Leave timing defaults unchanged.

**Proof** — [clock bounds and carry](../../../tpmsim/clock_control_test.go), rollback, idle host start, saved policy deadline and DA recovery with a fake clock. Rerun F1. Avoid assertions on elapsed wall time.

### V · Observation and snapshots

**Start in** `trace.go`, `trace_effects.go`, `inspect.go`, `trace_projection.go`. Move lifetime allocation, ring reads and the marked record append operations to `observationState` or its active record. Pass closed status explicitly. Keep handle-to-resource resolution and command ordering with the device. Copy detached public facts under the existing lock, sort and format after release. Preserve the existing disabled fast path and one record per observed exchange. Audit session state stays in the device.

**Proof** — [capture concurrency and slot reuse](../../../tpmsim/architecture_test.go), ring wrap and missed cursors, timing disabled/enabled, refusal traces and no duplicate NV or PCR effects. Mutate a returned snapshot and verify later captures are unchanged. Compare public schemas and absence of secret material. Run `make test-audit` and both race suites.

### C · Command processing and decoding

**Start in** `request.go`, `session_protection.go`, `policy_assert.go`, `platform_basic.go` and [the handler list](inventory.md#command-review-list). Keep the registry signature and the visible processing order in `dispatch.go`. Move `extraNonces` to an explicit-input helper receiving command sessions and the needed loaded-session lookup. Preserve nonce ordering and existing selection semantics.

For each of the 92 handlers, return a separate review table keyed by command name with its parameter completion check, first possible effect and one linked test or an explicit evidence gap. The integrator attaches this to the review record. Reuse `endParameters` for equivalent reader checks that preserve the first error and return `TPM_RC_SIZE`. Keep fixed-length, indexed truncation and special error contracts intact. Leave different return codes unchanged outside F5. In particular, [PolicyPCR](../../../tpmsim/conformance/boot_policy_test.go) and [PolicySigned](../../../tpmsim/conformance/policy_signed_test.go) already have specific expectations. Report candidates for separate reference comparisons. Do not move trailing checks to after the action.

**Proof** — F5 and [command boundaries](../../../tpmsim/conformance/command_boundaries_test.go), protected requests and replies, malformed frame versus extra parameter, [command rules](../../../tpmsim/command_rules_test.go) and both profiles. Recheck all advertised command attribute words against each reference by command index. Assert the platform set is a subset of each engine, independent of order and vendor-only commands. Add `TestCommandAttributeParity` in `refsim/command_attributes_test.go` using the F-series comparison command for refsim. Read all pages and check for duplicate indices and forward progress. Cross-check all viewer clause, table and page triples against the directory during Z.
