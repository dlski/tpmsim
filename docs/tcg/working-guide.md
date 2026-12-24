# Changing TPM behavior alongside the TCG specification

[Architecture and baseline](../architecture/README.md#tcg) · [Command directory](commands.md) · [Behavioral scope](../conformance/README.md) · [Parity evidence](../conformance/parity.md)

A reviewer should be able to follow one command from its Part 3 table to the first change in the device, then follow a shared rule to every command it affects. This guide describes how to make that possible. It is a design and review guide. The evidence table records which behaviors have actually been tested.

## Start with the question the change answers

Open the command directory at the affected operation. Follow **rules** to its registry entry, the handler name to its action and **Table** to the request in Part 3. Keep the response table beside it. Use the same specification revision throughout the change.

| Question | Read | Where the decision belongs |
|---|---|---|
| When does this rule apply, and how long does it last? | [Part 1 · Architecture](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf) | The device component that owns the rule, such as [authorization](../../tpmsim/authorization.go), [dictionary attack protection](../../tpmsim/dictionary_attack.go) or [startup](../../tpmsim/startup.go). |
| How are fields, bit positions, sizes and error selectors represented? | [Part 2 · Structures](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf) | [Wire readers and writers](../../tpmsim/internal/wire/codec.go), [response code encoding](../../tpmsim/internal/wire/response_code.go) and the encoder for the specific structure. |
| Which handles authorize this operation, what can fail and what changes? | [Part 3 · Commands](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf) | The [registry](../../tpmsim/registry.go) declares the command shape. [Dispatch](../../tpmsim/dispatch.go) performs shared processing. The named handler tells the operation's story. |

Use the [reference implementation and errata](../architecture/README.md#tcg) to investigate ambiguities. If engines disagree, record the revision, profile, input, observed results and reason for the chosen behavior in [scope](../conformance/README.md). For a reproduced discrepancy, mark the tested case **Different** in the evidence table and identify what remains unexplained.

## Read one action from top to bottom

Take [TPM2_NV_Write, Part 3 §31.7](../../tpmsim/nv.go). The [protected write walkthrough](../architecture/README.md#follow-one-protected-nv-write) covers the surrounding session and response work. Inside the action a reader should be able to answer four questions.

1. **Which entity and resource?** The first handle supplies authority. The second selects the NV index. Keep those roles distinct even when the caller uses the same handle twice.
2. **What arrived?** Read the data and offset in table order. Finish decoding before changing the index. Preserve the first read error and identify the correct parameter.
3. **What can still refuse the write?** Follow access and lock checks, index type, transfer size, offset and range. The last rejection is visible immediately before the call to `writeNV`.
4. **What changed?** The write stores bytes and sets WRITTEN. On the first write this changes the public Name. A later `NV_ReadPublic` can observe that effect, and `NV_Read` can check the data.

Use the same reading test for other handlers. Preserve command-specific ordering where it affects the outcome. A failed authorization can change dictionary attack accounting before the action runs. Distinguish such effects from changes to the target resource.

### Comments that help a reviewer

Start a handler comment with its exact TPM name and Part 3 clause. That line can stand alone. Add an explanation where a reader might miss a consequence, such as why the first write changes an NV index Name. Cite a specific clause or table when it clarifies an ordering rule or error selector. See the [comment guide](../architecture/comments.md) for examples of where these explanations belong.

## Decide what to share

Ask which specification change would force two callers to change together. Share that decision. Keep different permissions, limits and failure order visible at their call sites. A small function in the device package is often enough. Extract an internal package when it can work from explicit inputs without access to the live TPM.

| Shared decision | What stays specific to the caller | What to compare |
|---|---|---|
| Whether use of a protected credential is subject to lockout | Entity, authorization role, session binding and whether the policy actually uses an authValue | Direct authorization and a credential-requiring policy on the same entity. Include a policy that needs no credential as a control. |
| How a new authValue is decoded | Name algorithm, policy requirements and which credential authenticates the response | [ReadAuthValue](../../tpmsim/internal/wire/parse.go) checks the transmitted length before trimming padding. [checkAuthSize](../../tpmsim/change_auth.go) checks the canonical length for objects and NV indices. Compare [creation and rotation](../../refsim/object_auth_size_test.go) with the same padded value and use the credential afterward. |
| How complete parameter consumption is checked | Field order, parameter position and any specified exception | Prefer [endParameters](../../tpmsim/request.go) after the last field when its semantics apply. Compare an extra byte in an otherwise valid frame separately from a wrong header length. |
| Which state is authoritative | Part 2 bit packing, snapshot fields and viewer labels | After a state change, compare a follow-up command, [GetCapability](../../tpmsim/capability.go) and the [inspection snapshot](../../tpmsim/inspect.go) for the same device generation. |

These are review cases. Check existing behavior before reusing a nearby helper. For example, a helper that also enforces direct-password eligibility may reject a legitimate policy session. Share the narrower credential rule.

## Helpers below the command handler

Use [State ownership](../architecture/ownership.md) to choose the receiver for a helper. The worked example separates an NV index mutation from tracing and counter history.

A handler tells the reader **why this operation is allowed now**. A helper can answer a narrower question or perform a state change shared by several operations. These are functions close to the state they own. They need no extra dispatch layer.

### Read the caller on its own

Cover the helper bodies. Can a reader explain the decision, what can still fail and when state changes? Opening a helper to verify the details is normal. If the reader has to open it to discover *which decision it makes*, try a clearer name, a more precise input or bringing the few relevant lines back into the caller.

- **Keep an obvious operation visible.** In [NV_SetBits](../../tpmsim/nv_special.go), `old | bits` says exactly how the value changes. The interesting rule is what counts as the old value on the first write.
- **Name a decision that must stay consistent.** In [response processing](../../tpmsim/response.go), sizing and encoding both ask `needsResponseHMAC`. A reader can see why the reserved space and emitted bytes agree. Each caller handles its own work of counting or writing bytes.
- **Separate representation from command policy.** [PCR_Read](../../tpmsim/pcr_cmds.go) and [digestFor](../../tpmsim/pcr.go) interpret the same selection bits. Only the read limits how many digests it returns. Keep the returned bit and its digest together so a reader can check their correspondence.

When a helper spreads beyond its original command, name it for the guarantee its callers share. Compare a case where an apparently equivalent replacement would matter. For example, [BoundedTPM2B](../../tpmsim/internal/wire/codec.go) returns `COMMAND_SIZE` for a truncated payload within its limit, while [attestExtraRead2B](../../tpmsim/attest_extra.go) returns `INSUFFICIENT` with the parameter position. Preserve that distinction during cleanup.

### What makes an NV index writable?

There is no single `writableNV` decision for every operation. Follow [ordinary writes](../../tpmsim/nv.go), [typed updates](../../tpmsim/nv_special.go) and [lock commands](../../tpmsim/nv_lock.go) side by side.

| Call | What the caller learns or changes | What remains with the caller |
|---|---|---|
| `cmdCtx.nvPermission` → `nvArea.permits` | Checks whether the selected authority may use the requested direction. | A lock command can check permission even if the index is already locked. It checks the lock attributes itself. |
| `cmdCtx.nvAccess` | Checks the applicable platform lock, then permission. | The handler still owns the index type, transfer constraints and value to write. |
| `writeNV` | Calls [nvStore.write](../../tpmsim/nv_store.go) to update the index and counter maximum, then records one effect when tracing. | The caller supplies a valid range and the final bytes. Increment obtains its next value from the store before committing. |

`NV_Write` checks access before rejecting an incompatible index type. `NV_Increment`, `NV_SetBits` and `NV_Extend` use `nvIndexOfType` to check type before access. All four converge at `writeNV`. Combining the checks into one helper could change which error wins. If ordinary range validation grows, a name such as `checkNVWriteRange` states exactly what it establishes.

### How to read or introduce a helper

- **Lookup or check.** Make the guarantee of a successful result clear through the name, type or a brief comment. A pointer returned by a lookup still refers to live state. Prefer names such as `lookupObject` and `checkExtendLocality`. Keep checks free of device effects. For a new call with an ambiguous boolean, prefer a named direction or role.
- **Prepare.** Compute the next value or collect the inputs that could fail before changing the target. Keep the inputs explicit. Give preparation its own function when it clarifies ordering or has other callers.
- **Apply.** Use a verb that names the effect. Explain preconditions, coupled changes or trace effects that the code leaves unclear. Keep the first change visible at the call site. When a helper can return an error, make clear what, if anything, has already changed.

These are reading cues. A short action can perform a check or assignment inline. Preserve required effects on failure, such as [authorization failure accounting](../../tpmsim/dictionary_attack.go). A helper that performs accounting should make that effect explicit even when the command is refused.

### Examples across the device

| Area | Follow these calls | Review question |
|---|---|---|
| [PCRs](../../tpmsim/pcr.go) | `checkExtendLocality` → `extendPCRs` → `pcrState.extend` | Has the caller validated all digests before the first bank changes? Do the counter and trace reflect the banks actually extended? |
| [Objects](../../tpmsim/objects.go) | [`objectSlots.allocate`](../../tpmsim/object_slots.go) → `installTransient` | Finding a free slot leaves it empty. Which call publishes the object and assigns its observation lifetime? |
| [Sequences](../../tpmsim/sequences.go) | `sequenceAt`, `flushSequence` | Which completion paths release the handle, and can a later command still use the sequence after a refusal? |
| [Policies](../../tpmsim/policy_assert.go) | `extendPolicyAssertion` | Success already changes the digest. Can a later refusal leave it inconsistent with the assertion flags? |
| [Sessions](../../tpmsim/session.go) | [`sessionSlots.allocate`](../../tpmsim/session_slots.go), `addSession`, `resetPolicy` | Which operation allocates a slot and which changes an existing session in place? |
| [Hierarchy controls](../../tpmsim/hierarchy.go) | `hierarchyStartup.setEnabled`, `hierarchyFlushObjects` | Can a reader see when disabling a hierarchy also removes its loaded objects? |
| [Startup](../../tpmsim/startup.go) | `startSeed` → `commitStart` | What remains intact if seed preparation fails? |
| [Session audit](../../tpmsim/audit_session.go) | `prepareAudit` → `commitAudit` | Where are the original request inputs captured, and when does the audit digest advance? |

When changing a shared helper, read its callers in pairs. Choose one ordinary path and the most different caller. Write down what each has already checked, what can still fail and what the next command can observe. Keep different preconditions at the call sites when they explain a real difference in behavior.

## Follow state across boundaries

Before adding a field, find its owner in [device.go](../../tpmsim/device.go). Ask what survives a reset, restart, resume and host close/reopen. The [lifetime guide](../architecture/README.md#which-clock-and-which-resources-survive) distinguishes those transitions.

- **Device and startup state** own facts about resources. Derive a count from the owning inventory when practical. If a value must persist, check [image versions and restore](../../tpmsim/state_image.go) with an existing image.
- **Wire responses** encode the facts. Use named masks or explicit bit positions for sparse attributes. For example, check `TPMA_PERMANENT` against Part 2 §8.6, Table 40, including its reserved bits. A list of consecutive booleans can shift the meaning.
- **Inspection and the viewer** use detached public values. Preserve object and session lifetimes when handles are reused. Identify a PCR by bank and index. Keep formatting in [tpmaudit](../../tpmaudit/audit_projection.go).
- **Host tracing and faults** have their own lifetime. Check that tracing on or off gives the same device outcome. Keep diagnostic records separate from TPM session audit and persisted state.

## Verify the next command

Choose the smallest sequence that exposes the rule. For a change to NV counter reporting, record the initial counts, define one counter, read the counts, increment it, read again, then undefine it and check the baseline. The count of defined counters should change on definition and deletion. Incrementing changes the counter's value. This distinction is easy to miss in a test that ends at a successful increment.

For a refusal, vary one input at a time. Assert the complete response code, including any handle, parameter or session selector. Re-read the affected resource and check any expected accounting change. [NV state tests](../../refsim/nv_state_test.go) and [authorization lifecycle tests](../../refsim/lockout_test.go) illustrate this style.

Follow the [contribution checks](../../CONTRIBUTING.md#checks). Record the exact case and engines exercised in the [parity table](../conformance/parity.md). The command index check verifies documentation consistency. Behavioral claims need an exchange that observes the result.
