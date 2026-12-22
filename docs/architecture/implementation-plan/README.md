# Implementation plan for TPM state ownership

**Execution complete.** The [receipts](receipts.md) identify each input, changed files, test runs and results. The [method review](disposition.md) accounts for the 47 selected methods. The [command review](actions.md) covers the 92 handlers. Read the [open differences](review.md#execution-review) before using these results as parity evidence.

The [work orders](work.md), [baseline inventory](inventory.md) and [planning review](review.md) preserve the design and acceptance criteria used for this run. The instructions below document the procedure for reproducing it from the original baseline.

The goal is to make each shared state change auditable at one owner while keeping the Part 3 operation readable. First correct five observed discrepancies in isolation. Then transfer ownership without changing externally visible behavior. The final review checks both independently.

## Dispatch board

Only the integrator updates this board. Use separate Pi workers with DeepSeek for the bounded implementation tasks. The orchestrator owns review, integration and decisions on discrepancies. Each row has one writer. B and Z belong to the integrator. Change the status from **Ready** or **Waiting** to **Running**, **Review**, then **Accepted**. Record the worker, input digest, patch identifier and test log beside the row. Use **Blocked** with a concrete cause when a gate fails. A blocked worker returns evidence to the orchestrator and leaves independent tasks running. A passing worker report alone cannot release a dependent task.

| Order | Work order | Requires | Status | Evidence |
|---|---|---|---|---|
| 0 | B · Freeze the source and verify the baseline | Start of each run | Accepted | [Checks](receipts.md#integration-checks) |
| 1 | F1 · Credential use during lockout | B | Accepted | [Checks](receipts.md#f1) |
| 1 | F2 · Permanent property flags | B | Accepted | [Checks](receipts.md#f2) |
| 1 | F3 · NV authValue normalization | B | Accepted | [Checks](receipts.md#f3) |
| 1 | F5 · GetCapability trailing parameters | B | Accepted | [Checks](receipts.md#f5) |
| 2 | F4 · NV property counts | F2 | Accepted | [Checks](receipts.md#f4) |
| 3 | N · NV index and inventory | F1–F5 | Accepted | [Checks](receipts.md#n) |
| 4 | D · Dictionary attack state | N | Accepted | [Checks](receipts.md#d) |
| 5 | P · PCR banks and generation | D | Accepted | [Checks](receipts.md#p) |
| 6 | O · Objects and sequence slots | P | Accepted | [Checks](receipts.md#o) |
| 7 | S · Session slots and contexts | O | Accepted | [Checks](receipts.md#s) |
| 8 | H · Hierarchy transitions | S | Accepted | [Checks](receipts.md#h) |
| 9 | T · Clock and elapsed time | H | Accepted | [Checks](receipts.md#t) |
| 10 | V · Observation and snapshots | T | Accepted | [Checks](receipts.md#v) |
| 11 | C · Command processing and decoding | V | Accepted | [Checks](receipts.md#c) |
| 12 | Z · Integration, documentation and final review | C | Accepted | [Checks](receipts.md#z) |

The first four correction workers may run in parallel from B. F4 starts from accepted F2 because both touch `capability.go`. Integrate corrections in F1, F2, F3, F4, F5 order. N and D are the pilot. Review their combined result before P. Thereafter use one structural writer at a time. The same state fields appear in startup, inspection, restore and many tests. Parallelize read-only review and independent test execution on frozen copies. Never merge competing implementations of those shared files.

## B · Freeze and verify

1. Read [AGENTS.md](../../../AGENTS.md), the [TCG guide](../../tcg/working-guide.md), [ownership guide](../ownership.md) and [profile scope](../../conformance/README.md). Work from the standalone repository root. Check the [baseline fingerprint](review.md). If it changed, reconcile the affected rows and rerun baseline checks before issuing work.
2. The planning checkout has no initial commit. Create a fresh private directory outside the checkout. Copy the working source, including untracked files, without `.git`, state images, credentials, profiles, test binaries or local build output. Verify the source fingerprint and keep this copy unchanged. Give each worker a separate copy of its accepted input. Do not initialize, stage, commit, reset or publish anything in the user's repository.
3. Save a manifest of relative filenames and content hashes per input. Compare a worker's output with **its own** input, including new files. Review each diff. Apply only the reviewed paths to the integration copy after comparing their preimages. If another accepted patch changed a preimage, rebase the task on that copy and retest. Never synchronize a whole worker directory over another tree.
4. From a separate disposable copy of B, create synthetic state images using the existing [version selection](../../../tpmsim/state_image.go). Use an unmodified enrollment device for v2, an incremented platform counter for v3 and explicit platform DA settings for v4. Verify the actual version in each case. Keep fixtures privately outside the source and workers' patches. Use a fixed test clock. Save the expected public NV Names, counter value, DA settings and failure counts for comparison. Load each compatible profile again after N+D and at Z. Compare public behavior. Never publish images or compare random key material.
5. Run the final check block below as a baseline. Use the same toolchains and profiles for comparison. Record any pre-existing failure before attributing it to a worker.

## Worker handoff

Substitute the three bracketed values. Give each worker only its assigned checkout. The integrator retains the source manifest and runs documentation generation.

```text
Implement only work order [ID] in [COPY], based on [INPUT DIGEST].
Read AGENTS.md. In docs/architecture/implementation-plan/ read README.md,
work.md, inventory.md and review.md.
Use the named owner, edit scope and acceptance cases. Preserve the two profiles,
public API and image format. Keep unrelated behavior and test expectations intact.
Show a failing case first for a correction. For a structural task, establish
passing characterization tests before moving behavior. Run the worker checks.
Return a reviewable diff including new files and the receipt below. Do not edit
the board, generated docs, other checkouts or Git history. Do not delegate.
If evidence conflicts with the order, preserve the failing case and return BLOCKED
with the exact discrepancy. Do not relax the assertion or choose a new contract.
```

**Receipt** — ID, input digest, changed paths, old and new state owner, callers checked, first effect, failure behavior, test names and commands, results per engine, skipped checks and reason, remaining differences. Include a short reproduction with synthetic inputs. Exclude credentials, device images and raw sensitive data.

## Acceptance between tasks

- The worker runs focused tests from its order and `make test-core`. For C also run the new reference attribute comparison on all engines. For F1–F5 also run the named comparison on both native engines. Assert that the selected tests and engine subtests actually ran. A skipped case cannot close a comparison.
- A separate read-only reviewer follows the [review checklist](review.md) and reports each unmet condition with a source path, failing observation and expected result. The integrator resolves scope, reruns the affected tests and accepts or returns the patch.
- The integrator runs `make update-commands` when source or evidence links move, inspects the generated diff, then runs `make test`. Run both reference targets after corrections, after N+D, after P, after O+S, after H+T and after V+C. A failed gate holds the next stage. Keep the last accepted copy intact for recovery.
- No changes to public Go APIs, module dependencies, registry shape, command count, default profile selection, state image versions, inspection schema, trace vocabulary or viewer layout. A need to break one of these contracts goes back to the integrator with evidence. Newly discovered differences outside F1–F5 get a focused case and a separate decision.

## Z · Finish and verify

The integrator reconciles [the directory](../../tcg/commands.md), [parity evidence](../../conformance/parity.md), [scope](../../conformance/README.md), [viewer references](../../../tpmaudit/audit_command_refs.go), [architecture](../README.md) and both guides with the implementation. Replace proposed examples that have become real with links to the final owners. Keep the inventory as the original baseline. Attach a final disposition for each selected method and applicable handler in the review record. Check public package exports and module files against B. Run the complete block from the root with shell failure propagation enabled.

```sh
set -e
export GOWORK=off
make test
make test-reference
make test-swtpm
for mod in tpmsim tpmaudit; do
    CGO_ENABLED=0 go -C "$mod" vet ./...
    CGO_ENABLED=1 go -C "$mod" test -race -count=1 -shuffle=on ./...
done
CGO_ENABLED=1 go -C refsim vet ./...
```

Record the exact successful runs, any open differences and the final changed paths. Compare the user's current files to the original manifest before applying accepted changes. Preserve concurrent edits. Verify the resulting checkout with `make test`. Mark Z accepted only when the reviewed diff is present and the checks pass. No automatic release or commit.
