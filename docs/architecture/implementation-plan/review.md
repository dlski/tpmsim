# Plan review and acceptance record

[Dispatch board](README.md) · [Work orders](work.md) · [Baseline inventory](inventory.md)

## Planning review — 2026-12-22

**Planning decision** — ready for the baseline step. The [execution review](#execution-review) below supersedes this initial assessment.

### Reproduce the input

The working tree had no Git commit. The following digest covers the non-Markdown contents of the three modules, tools and examples. Run at the repository root. Compare the Makefile and documentation separately in the full per-worker manifest. The digest identifies the reviewed source and will change during implementation.

```sh
find tpmsim tpmaudit refsim tools examples -type f ! -name '.DS_Store' ! -name '*.md' -print |
    LC_ALL=C sort |
    while IFS= read -r file; do shasum -a 256 "$file"; done |
    shasum -a 256
```

Planning digest — `90132c4a7812efaf2c3bce6768d9302cbd510c54a44c7a4f4133c13fc4d6c978`.

| Verified in a disposable copy | Result |
|---|---|
| Go toolchain inside the core module | Go 1.27.0, darwin/arm64 |
| Pure Go core, conformance, viewer, CLI and example tests | Passed |
| Command directory and evidence checks | 92 rows in order and 92 evidence links |
| Native reference tests | Microsoft passed, Microsoft plus swtpm 0.10.2 passed |
| Vet | All three modules passed |
| Race detector with shuffle | Core and viewer modules passed |
| Go syntax inspection of production files in the core package | 168 direct methods on `*TPM`, 92 command functions. Of those functions, 44 access a top-level TPM field directly, including 30 accessing device, startup or lifecycle state. |
| Evidence classifications | 49 Both, 11 Microsoft, 7 Different, 25 Local |

The existing tests passed before any corrective patch. The earlier focused comparisons below were disposable diagnostics. F1–F5 turn them into checked-in tests. Repeat the comparisons on the frozen input before drawing conclusions about the worker's fix.

| Task | Earlier observation | Acceptance evidence |
|---|---|---|
| F1 | Under lockout a direct read was refused while a PolicyAuthValue read succeeded. Both references refused both. | Same protected credential and state, same refusal, stable count. Control policy without credential remains usable. |
| F2 | Clear-disable and lockout changed bits 3 and 4. Both engines changed 8 and 9. | Compare masked deltas and snapshot values in both directions. |
| F3 | A canonical password after a padded definition failed locally. Both engines accepted it. | Definition and rotation agree, no spurious failure counted. |
| F4 | Defined counter left the two local properties at zero. Both references reflected the definition. | Per-engine deltas across define, increment and removal. |
| F5 | A correctly framed GetCapability with one excess parameter byte returned 0x142 locally and 0x095 on both engines. | Exact 0x095 with a separate frame-length control. |

### Plan consistency checks

The preflight checked 16 board entries against the work orders, matched all 168 receiver names to their files, compared all 92 command rows against the live directory and matched its clause, table and page to the viewer. The only overlap among correction write sets was `capability.go` for F2 and F4. The board explicitly orders them. The 47 selected methods are distributed across N (5), D (5), P (2), O (9), S (3), H (3), T (1), V (18) and C (1).

### Decisions made in review

| Risk found | Decision |
|---|---|
| The simulator and the default profile have different command coverage. | Preserve 24 enrollment and 92 platform commands. Run the F3 definition case in enrollment. Rotation requires platform. F5 runs on both. |
| The capability fixes target the same switch. | Sequence F2 then F4. Compare flags by mask and inventory by delta. Do not copy entire reference property words. |
| NV witnesses differ between devices and across time. | Count definitions including provisioned indices. Treat dynamic handle visibility separately. Take a baseline before changing anything. |
| Several error codes already have explicit compatibility tests. | Change only the verified GetCapability case. Review all decoder endings in C. Additional divergences require their own reproducible comparisons. |
| A return code can describe a failed command with an expected accounting effect. | Check target state and failure counters separately. Preserve the documented enrollment nonce exception and profile-specific ordering. |
| Copying the state for a new owner could split lifetimes. | Keep one authoritative field, unchanged image encoding and startup boundaries. Check pristine B images with the final code. |
| Independent edits to membership and tracing can double-report changes. | N and O establish effects first. V migrates their recording later. A refusal may have a command record and zero resource effects. |
| Handler locations move during seemingly local edits. | Only the integrator refreshes links. Check directory, parity and viewer references separately. |
| A passing test run can hide a filtered or unavailable comparison. | Require named cases in verbose output with all intended engines. Record versions and any skipped checks. |

## Review checklist

Use this checklist for a read-only review of each candidate. Return a blocking finding for a missing required case, a changed public contract, a newly divergent result or unexplained extra state access. Describe cosmetic suggestions separately.

1. Compare the patch against the task's own input manifest. Account for new files, changed callers and test expectation changes. Reject unrelated changes.
2. Follow the first success and refusal through the registry, handler and owner. Identify the last refusal, first target mutation, coupled fields, trace emission and next command that proves the result.
3. Check another caller with different preconditions. Search for writes to the same fields outside the owner, including reset, Clear, restore, manufacture and fault paths. Record why each remaining writer is necessary.
4. Check for new mutable aliases, callbacks under the device lock, duplicate locking, hidden device back-pointers and diagnostic exposure of private values. Confirm the new owner can be tested using its actual inputs.
5. Check full refusal selectors, state after a failed command, profile and image continuity, trace-on/off equivalence and the tests required by the work order. Identify the exact reference cases run.
6. For a structural task compare against the **accepted corrections**, including F1–F5. The original source is the baseline for unchanged contracts.

### Required record at acceptance

Append a row per work order using the following columns. Link the detailed result from the corresponding dispatch row. For each of the 47 targeted methods, record its final owner or the coordination it still performs. For each of the 92 handlers, C records the decoder ending, first effect or read-only result and test evidence. Z reconciles these lists with the final source and separately lists open gaps.

| ID and input | Changed files and result | Owner and remaining writers | Evidence and skips | Reviewer and decision |
|---|---|---|---|---|
| Planning | Documentation only | No implementation changed | Baseline above | Self-review complete |

**Outside this change** — adding commands, converting the 25 local cases into a full parity campaign, resolving all documented engine differences, changing crypto algorithms or formats, public tool APIs and UI expansion. List any new discrepancy with a focused case. A structural patch cannot implicitly close a parity gap.

## Execution review

Codex reviewed the Pi implementation patches locally, integrated changes and reran the [checks](receipts.md#integration-checks). The [method dispositions](disposition.md) explain the remaining coordination. The [command actions](actions.md) link parameter completion and first effects to test evidence. The [receipts](receipts.md) list each reviewed path and identify the input manifest. Review was by the integrator. There was no second independent reviewer.

**Open at the time of this review.** [NV handle enumeration](../../conformance/README.md#nv-handle-visibility) still differs with the owner hierarchy disabled. The count of defined indices agrees. The comparison pins the difference separately from F4. The [evidence table](../../conformance/parity.md) still has 25 local cases. Attribute parity tests metadata, and does not establish behavioral parity for every command or hardware TPM. The [decoder review](actions.md) preserves existing special return codes outside F5. Compare trailing input for PolicyPCR and PolicySigned independently before changing those contracts.

| ID and input | Changed files and result | Owner and remaining writers | Evidence and skips | Reviewer and decision |
|---|---|---|---|---|
| B `c7968a9439c9` | Baseline frozen | Integrator, synthetic fixtures only | [Gates](receipts.md#integration-checks) | Codex, accepted |
| F1 `c7968a9439c9` | [Paths](receipts.md#f1) | Credential gate and DA accounting | [Red and green](receipts.md#corrections-on-the-same-fixtures) | Codex, accepted |
| F2 `c7968a9439c9` | [Paths](receipts.md#f2) | Capability projection | [Red and green](receipts.md#corrections-on-the-same-fixtures) | Codex, accepted |
| F3 `c7968a9439c9` | [Paths](receipts.md#f3) | Definition and credential rotation | [Red and green](receipts.md#corrections-on-the-same-fixtures) | Codex, accepted |
| F4 `819c61456e56` | [Paths](receipts.md#f4) | Inventory properties | [Red and green](receipts.md#corrections-on-the-same-fixtures) | Codex, accepted |
| F5 `c7968a9439c9` | [Paths](receipts.md#f5) | GetCapability reader | [Red and green](receipts.md#corrections-on-the-same-fixtures) | Codex, accepted |
| F `c7968a9439c9` | [Paths](receipts.md#f) | Integrator, combined F1–F5 | [Gates](receipts.md#integration-checks) | Codex, accepted |
| N `18351c353d7a` | [Paths](receipts.md#n) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| D `97d17a232bf3` | [Paths](receipts.md#d) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| P `2cf6f8f100c7` | [Paths](receipts.md#p) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| O `f28cedd30500` | [Paths](receipts.md#o) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| S `d6300b960e14` | [Paths](receipts.md#s) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| H `580a37fa4365` | [Paths](receipts.md#h) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| T `336718ff11ae` | [Paths](receipts.md#t) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| V `54891127a6bd` | [Paths](receipts.md#v) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| C `a37b812f03da` | [Paths](receipts.md#c) | [Owners](disposition.md) | [Gates](receipts.md#integration-checks) | Codex, accepted |
| Z `3b7e9510309e` | [Paths](receipts.md#z) | Integrator, documentation and verification | [Gates](receipts.md#integration-checks) | Codex, accepted |

### Other paths checked

Manufacture and image load construct persistent state without command effects. Reset and startup replace volatile membership. Clear prepares replacement material before replacing hierarchy values and removing affected resources. Saving a session removes loaded membership only after wrapping succeeds. The reservation remains in the context state until load, explicit release or reset. The [clock coordinator](../../../tpmsim/startup.go) resets fractional carry at the startup boundary and distributes one adjusted interval to time, sessions and DA recovery.

The [trace coordinator](../../../tpmsim/trace.go) retains command boundaries, lifecycle timing and ordering under the device lock. Observation owns record updates, ring reads and lifetime allocation. The added PCR change recorder and created-object Name recorder also use that owner. The [capture path](../../../tpmsim/inspect.go) detaches public fields before unlocking, then sorts and projects them. An early PCR test used an incorrect literal for the effect kind. It now checks the existing public constant and exactly one matching effect.

**Subsequent reference work.** [The parity matrix](../../conformance/parity.md) now links all 92 commands to comparisons on both engines. [The disposition of the differences](../../conformance/README.md#differences-by-command) includes the fixes to NV enumeration and platform NV write decoding. The planning counts above describe the original baseline.
