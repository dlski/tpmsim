# Final owners of the 47 selected methods

Each row starts with a method on the original device. Follow the link to the current implementation. Methods retained on TPM coordinate more than one resource or translate a state lookup to a command-specific error. The [baseline](inventory.md) lists the original receiver set. Of the selected methods, 35 moved off TPM and 12 remain as coordinators.

| Step | Original method | Current owner | Responsibility |
|---|---|---|---|
| N | `deleteNV` | [`nvStore.remove`](../../../tpmsim/nv_store.go) | Remove one member without erasing counter history. |
| N | `nvAccess` | [`cmdCtx.nvAccess`](../../../tpmsim/nv.go) | Apply the profile lock rule before permission checks. |
| N | `nvPermission` | [`cmdCtx.nvPermission`](../../../tpmsim/nv.go) | Resolve the authorizing position, then test the permitted direction on the index. |
| N | `startNV` | [`nvStore.startupClear`](../../../tpmsim/nv_store.go) | Apply startup-only clearing without emitting client writes. |
| N | `writeNV` | [`TPM.writeNV`](../../../tpmsim/nv.go) | Commits through nvStore and records the completed write once. |
| D | `applyDictionaryAttackParameters` | [`persistentState.applyDictionaryAttackParameters`](../../../tpmsim/da_parameters.go) | Publish new limits and reconcile the existing DA state together. |
| D | `authFailure` | [`TPM.authFailure`](../../../tpmsim/authorization.go) | Chooses which credential failed and maps DA accounting to a session error. |
| D | `daLimits` | [`daParameters.limits`](../../../tpmsim/da_parameters.go) | Convert stored parameters to effective timing and threshold limits. |
| D | `tickDA` | [`daState.advance`](../../../tpmsim/dictionary_attack.go) | Advance recovery with the single elapsed interval supplied by the device. |
| D | `updateLockout` | [`daState.updateLockout`](../../../tpmsim/dictionary_attack.go) | Recompute lockout from the current count and threshold. |
| P | `bank` | [`pcrState.bank`](../../../tpmsim/pcr.go) | Find an active bank by algorithm. |
| P | `extendPCRs` | [`TPM.extendPCRs`](../../../tpmsim/pcr.go) | Applies the selected digests through pcrState and reports bank changes. |
| O | `addObject` | [`TPM.prepareObject` and `TPM.publishLoadedObject`](../../../tpmsim/objects.go) | Prepare the key and parent binding, then publish the handle once the response fits. |
| O | `addSequence` | [`TPM.addSequence`](../../../tpmsim/sequences.go) | Prepares hash or event state using active banks and shares the object allocator. |
| O | `flushSequence` | [`TPM.flushSequence`](../../../tpmsim/sequences.go) | Removes the slot and reports the old lifetime. |
| O | `freeObjectHandle` | [`objectSlots.allocate`](../../../tpmsim/object_slots.go) | Choose the first free key or sequence slot without installing it. |
| O | `hierarchyFlushObjects` | [`TPM.hierarchyFlushObjects`](../../../tpmsim/hierarchy.go) | Removes matching transient objects and records each retired lifetime. |
| O | `installTransient` | [`TPM.installTransient`](../../../tpmsim/objects.go) | Assigns an observation lifetime, publishes the object and reports it. |
| O | `lookupObject` | [`TPM.lookupObject`](../../../tpmsim/objects.go) | Selects the transient or persistent namespace. |
| O | `objectAt` | [`TPM.objectAt`](../../../tpmsim/objects.go) | Resolves both namespaces and selects a handle-specific command error. |
| O | `sequenceAt` | [`TPM.sequenceAt`](../../../tpmsim/sequences.go) | Resolves a handle and reports the indexed mode error for a non-sequence. |
| S | `addSession` | [`TPM.addSession`](../../../tpmsim/session.go) | Checks the loaded limit, asks for a handle, initializes start time and nonce and reports installation. |
| S | `freeSessionHandle` | [`sessionSlots.allocate`](../../../tpmsim/session_slots.go) | Consult both namespaces and saved reservations before choosing a slot. |
| S | `sessionSlotInRange` | [`sessionSlots.inRange`](../../../tpmsim/session_slots.go) | Check the shared handle range independently of loaded capacity. |
| H | `clearDisabled` | [`hierarchyState.clearDisabled`](../../../tpmsim/hierarchy.go) | Read the persistent control used by Clear, capabilities and inspection. |
| H | `hierarchyEnabled` | [`hierarchyStartup.enabled`](../../../tpmsim/hierarchy.go) | Check availability against the reset-scoped switches. |
| H | `hierarchySetEnabled` | [`hierarchyStartup.setEnabled`](../../../tpmsim/hierarchy.go) | Change a validated switch. The handler decides whether to flush. |
| T | `adjustElapsed` | [`lifecycleState.adjustElapsed`](../../../tpmsim/clock_control.go) | The lifecycle clock retains fractional carry across samples. |
| V | `assignLifetime` | [`observationState.assignLifetime`](../../../tpmsim/inspect.go) | Allocate the next observation ID only when observation is enabled. |
| V | `traceAllocatedObject` | [`observationState.traceAllocatedObject`](../../../tpmsim/trace_effects.go) | Join the installed handle to its lifetime, parent and public Name. |
| V | `traceAllocatedSession` | [`observationState.traceAllocatedSession`](../../../tpmsim/trace_effects.go) | Bind the installed session handle to its lifetime. |
| V | `traceConsumed` | [`observationState.traceConsumed`](../../../tpmsim/trace_effects.go) | Mark the final use of a session. |
| V | `traceContext` | [`observationState.traceContext`](../../../tpmsim/trace_effects.go) | Link a save, restore or release to its instance. |
| V | `traceContinued` | [`observationState.traceContinued`](../../../tpmsim/trace_effects.go) | Report a continuing authorization session. |
| V | `traceFault` | [`observationState.traceFault`](../../../tpmsim/trace_effects.go) | Record the diagnostic fault label. |
| V | `traceFlushedObject` | [`observationState.traceFlushedObject`](../../../tpmsim/trace_effects.go) | Identify the retired object instance before handle reuse. |
| V | `traceFlushedSession` | [`observationState.traceFlushedSession`](../../../tpmsim/trace_effects.go) | Identify the retired session instance. |
| V | `traceNVDefined` | [`observationState.traceNVDefined`](../../../tpmsim/trace_effects.go) | Capture public size, index and Name at definition. |
| V | `traceNVLock` | [`observationState.traceNVLock`](../../../tpmsim/trace_effects.go) | Capture the lock transition and index. |
| V | `traceNVUndefined` | [`observationState.traceNVUndefined`](../../../tpmsim/trace_effects.go) | Capture the departing index and Name. |
| V | `traceNVWritten` | [`observationState.traceNVWritten`](../../../tpmsim/trace_effects.go) | Record the changed range without retaining the payload. |
| V | `tracePCRExtend` | [`observationState.tracePCRExtend`](../../../tpmsim/trace_effects.go) | Record one bank, index and resulting measurement. |
| V | `tracePageLocked` | [`observationState.tracePageLocked`](../../../tpmsim/trace.go) | Select records and publish cursor state with the supplied closed flag. |
| V | `tracePolicyDigest` | [`observationState.tracePolicyDigest`](../../../tpmsim/trace_effects.go) | Copy the bounded policy digest into the trace. |
| V | `traceSeq` | [`observationState.traceSeq`](../../../tpmsim/trace_effects.go) | Associate a sequence number with the current observation. |
| V | `traceShutdown` | [`observationState.traceShutdown`](../../../tpmsim/trace_effects.go) | Distinguish state-preserving shutdown from clear shutdown. |
| C | `extraNonces` | [`extraNonces`](../../../tpmsim/session_protection.go) | The command passes session order and loaded membership explicitly. |
