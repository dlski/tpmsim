# Working in tpmsim

These instructions apply across this repository. For TPM work, use both guides together.

1. [TCG working guide](docs/tcg/working-guide.md) — follow the specification, command order and refusal paths.
2. [State ownership](docs/architecture/ownership.md) — choose the smallest receiver that can keep related state consistent. Use device-wide access for coordination. See the worked NV write and counter example before moving a mutation.

Find the operation in the [command directory](docs/tcg/commands.md). For build and module conventions see [CONTRIBUTING.md](CONTRIBUTING.md).

## Keep the specification and code readable together

- Start from the repository's [TCG baseline and errata](docs/architecture/README.md#tcg). Identify the affected profile and check [documented differences](docs/conformance/README.md).
- Give each shared decision one owner. Part 1 explains device and session rules, Part 2 defines representations, and Part 3 describes the command. Keep the operation-specific checks, their order and the first effect visible in the handler.
- For [helpers below the handler](docs/tcg/working-guide.md#helpers-below-the-command-handler), make the distinction between checking and changing state clear. Share the effect when callers have different preconditions. Preserve their refusal order.
- Keep command entries in Part 3 order. Match the command name and clause in the registry, handler comment and directory. Explain a surprising refusal, ordering constraint or compatibility decision where it occurs.
- Keep the simulator and viewer buildable with `CGO_ENABLED=0`. The viewer reads detached public records. Keep native reference dependencies in `refsim/`. Never expose secrets through inspection, traces or examples.

## Show what changed

- For behavior changes, test a successful exchange and a focused refusal. Check the full response code and use a later command to verify the resulting state. When a shared rule changes, exercise a second caller.
- For command or evidence edits, follow [Changing a command](CONTRIBUTING.md#changing-a-command). Review generated links and check the viewer's [Part 3 references](tpmaudit/audit_command_refs.go).
- Run checks appropriate to the change from the repository root. Use `make check-commands` for command documentation, `make test` for the Go suites and [reference checks](CONTRIBUTING.md#checks) for relevant behavior. Report what ran, any skipped comparison and any remaining difference.
