# Choosing who owns a TPM state change

**For contributors deciding where a state change belongs.** Give a function the smallest receiver that can keep the relevant state consistent. The command decides whether the operation is allowed. The resource updates its own state. The device coordinates effects across resources.

For example, writing a nonvolatile (NV) index changes its bytes and possibly its identity. Updating a counter can also change the highest value the device has ever assigned. That second fact must survive deletion of the index.

## Choose a receiver before writing a helper

Name the fact that must remain true after the call. Then ask which fields must change together to guarantee it.

| If the decision needs… | Start with… | Example |
|---|---|---|
| Only explicit inputs | A function without a receiver | [`nvName`](../../tpmsim/nv.go) derives a Name from one public area. |
| One resource | A method on that resource | [`session.resetPolicy`](../../tpmsim/session.go) clears restrictions together and preserves the session identity. |
| Several resources or a value that survives their deletion | The owner of that inventory | A counter's first value depends on the highest value ever assigned, including deleted indices. |
| Command-specific ordering, roles or error positions | The Part 3 handler and existing shared command processing | [`NV_Write`](../../tpmsim/nv.go) identifies the authorizing handle and target, checks access and validates the transfer. |
| Several subsystems in one transition | A device-level coordinator | [`Clear`](../../tpmsim/clear.go) prepares replacement material before changing hierarchies, resources, lockout state and clocks. |

A useful test is to imagine changing one rule. If changing how a session resets requires editing object allocation, ask why those operations share an owner. If a method needs the whole device only to report a trace, separate the mutation from its observation.

## Worked example — an NV write

Trace [`cmdNVWrite`](../../tpmsim/nv.go) with the [typed updates](../../tpmsim/nv_special.go). Each caller reaches `writeNV` with a valid range and the final bytes. A counter first asks the store for its next value, so overflow can refuse the operation before anything changes.

| Call | Responsibility |
|---|---|
| `cmdCtx.nvAccess` | Apply the profile's lock rules and check permission for this authorization position. |
| `nvStore.nextCounter` | Choose the next value from the index or the device high-water mark. Check overflow. |
| `TPM.writeNV` | Coordinate one completed store write and one optional trace effect under the device lock. |
| [`nvStore.write`](../../tpmsim/nv_store.go) | Apply the local change, then raise the persistent maximum if this is a counter. |
| [`nvArea.write`](../../tpmsim/nv.go) | Copy the bytes and set both the internal written flag and public WRITTEN bit. The first write changes the Name. |

An individual index cannot recover the history of a deleted counter. The store holds that history independently of live membership. [Image restore](../../tpmsim/state_image.go) reconstructs the inventory and the maximum together. It emits no client write. [The counter test](../../tpmsim/nv_store_test.go) checks deletion followed by save, reopen and a fresh increment.

[Handle enumeration](../../tpmsim/capability.go) lists defined NV indices even when access is disabled. An NV handle can be reused. [`nvArea.platformCreated`](../../tpmsim/nv.go) supplies the hierarchy decision for [access](../../tpmsim/resources.go), deletion and [Clear](../../tpmsim/clear.go). It also covers provisioned EK certificates in older images that lack PLATFORMCREATE. [Fault injection](../../tpmsim/fault.go) uses the area's recorded origin because only a provisioned certificate should consume a wrong-certificate fault. [Image restore](../../tpmsim/state_image.go) resolves missing origin information once. [Inspection](../../tpmsim/inspect.go) copies that fact to `inspect.NV.ProvisionedEK`. The [viewer](../../tpmaudit/audit_projection.go) uses the flag to identify an EK certificate slot. It never needs the certificate bytes.

**Where the boundary stops.** Keep command-specific access and type checks in their current order. An ordinary write and a typed update can reach the same mutation through different checks. [Lock commands](../../tpmsim/nv_lock.go) can check permission even on an already locked index. A single `writableNV` helper would obscure those differences.

## Keep ownership separate from lifetime

[Device state](../../tpmsim/device.go) is grouped by what survives each transition. Preserve that information as behavior moves. For example, PCR allocation persists, while active banks and the update counter live in startup state. [Allocation](../../tpmsim/pcr_allocate.go) can build the banks. An extension needs the active banks and counter. [Startup](../../tpmsim/startup.go) coordinates the transition between them. Keep one authoritative copy of each field.

- Keep the existing device lock around a command. Private helpers run under the caller's lock. Calling a public locking method from inside a handler can deadlock.
- Keep the public `TPM` API and registry signature stable when a narrower private receiver solves the problem. A stored pointer back to `TPM`, an embedded device or an interface exposing its entire method set restores the same broad access.
- Start with concrete types in the existing package. Go permits other files in that package to access private fields. Check all writers during review. A separate package is useful when it can enforce a real boundary through a small API.
- Keep [inspection](../../tpmsim/inspect.go) detached. Copy approved fields under the device lock. Keep live pointers, credentials and viewer callbacks out of the result.

## Review a change by following its effects

For the NV example, search for writers of `Data`, both written flags and `counterMax`. Include [startup clearing](../../tpmsim/nv_store.go), manufacture and restore. Those transitions may initialize or clear a value without issuing a client write. Routing them through a traced command path would invent history.

| Exercise | Check after the call |
|---|---|
| First ordinary write, then overwrite | Read back bytes and public Name. Check both written flags and one write effect per success when tracing is enabled. |
| Refused write to a locked index | Check the complete return code, unchanged data and absence of a write effect. A command record can still describe the refusal. |
| Increment, delete, reopen the saved image, define a new counter and increment | The first new value exceeds the old high-water mark. |
| Repeat with tracing disabled | Device results agree. Only observation changes. |

Start with the [NV lock tests](../../tpmsim/nv_lock_test.go), [typed index tests](../../tpmsim/nv_special_test.go) and [reference trajectories](../../refsim/nv_state_test.go). Add missing cases for the rule being changed. For a structural refactor, preserve behavior and isolate any correction in a separately tested change. Follow the [repository checks](../../CONTRIBUTING.md#checks).

[TCG working guide](../tcg/working-guide.md) · [Device architecture](README.md) · [Comment guide](comments.md) · [Command directory](../tcg/commands.md)
