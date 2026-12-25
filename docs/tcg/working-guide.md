# Changing TPM behavior

**For contributors implementing or reviewing a command.** Start with the rule in the Trusted Computing Group (TCG) TPM Library v185 and its errata. Follow the command through its last possible refusal, its first state change and the next request that can observe the result.

Use a software TPM to check a concrete input. When two engines disagree, record the command, input, versions, profile, response and reason for the simulator’s choice.

| Question | Specification | Owner in Go |
|---|---|---|
| When does a rule apply and how long does it last? | Part 1, Architecture | Authorization, startup or the component that owns the state |
| How are bits, sizes and error positions encoded? | Part 2, Structures | Wire reader, writer or a specific structure encoder |
| Which handles authorize an action and what can fail? | Part 3, Commands | Registry for the shape, shared dispatch for common checks, handler for the operation |

The [command directory](commands.md) lists each operation in Part 3 order. **Rules** opens its registry entry. The handler link opens the action. The table number identifies the request in the specification.

## Read one action from top to bottom

For `TPM2_NV_Write` (Part 3 §31.7), the first handle supplies authority. The second selects a nonvolatile index. They have separate roles even when their values match.

1. Decode data and offset in wire order. Preserve the first read error and its parameter number.
2. Check access, locks, index type, transfer size, offset and range. The last refusal is visible before `writeNV`.
3. Commit the bytes and set WRITTEN. The first write changes the index Name. Check it with `NV_ReadPublic` and verify the bytes with `NV_Read`.

Keep the command name and Part 3 clause above the handler. Explain a surprising constraint where it applies. Omit commentary that repeats the code.

## Decide what to share

Share a decision when the same rule would force callers to change together. Keep differences in authority, order and limits visible.

- `ReadAuthValue` checks the transmitted length before trimming padding. `checkAuthSize` checks the canonical length for objects and NV indices. Test creation and rotation with the same padded value.
- `endParameters` checks for unconsumed bytes. Test one extra byte in a correctly framed command separately from a wrong header length.
- A credential can be subject to lockout through a password or a policy. Include a policy that needs no credential as a control.

## Helpers below the command handler

A lookup finds a resource. A check explains what is allowed. A mutation commits a change. Keep the first effect visible. Use an internal package for work with explicit inputs that needs no live device.

### Read the caller on its own

Hide the helper bodies. Can a reader tell what can still fail, which decision each call makes and where state changes? If a helper hides the decision, narrow its inputs, rename it or put the few relevant lines in the caller.

- Keep `old | bits` visible in `NV_SetBits`. Explain how an unwritten index gets its initial value.
- Use `needsResponseHMAC` for sizing and encoding so the reserved space agrees with the emitted bytes.
- Share PCR selection bit operations. Only `PCR_Read` limits the returned digest count. Keep the returned selection bit next to its digest.

### What makes an NV index writable?

| Call | Guarantee | What remains with the caller |
|---|---|---|
| `cmdCtx.nvPermission` | The authority may use the requested direction. | A lock command still checks lock attributes. |
| `cmdCtx.nvAccess` | The applicable platform lock and permission checks pass. | Check index type and transfer constraints in the order the command requires. |
| `writeNV` | The store updates the index and counter maximum and records one effect when tracing. | Supply a valid range and the final bytes. |

`NV_Write` checks access before type. `NV_Increment`, `NV_SetBits` and `NV_Extend` check type first. Combining both decisions can change which error the caller sees. All four share the final write.

## Verify the next command

Test success and one refusal. Check the entire response code, including the handle, session or parameter position. Read the resource again. A failed authorization can increment the lockout counter even when the target is unchanged.

For shared rules, repeat with another caller. For state that crosses a restart, check the next command after reopening. Compare inspection and capability results at the same device generation.

[Architecture](../architecture/README.md#tcg) · [Ownership](../architecture/ownership.md) · [Comments](../architecture/comments.md) · [Test evidence](../conformance/parity.md)
