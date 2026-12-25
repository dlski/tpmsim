# Contributing

**For contributors changing the simulator, viewer or tests.** From the checkout root, run `make test` with Go 1.27 or newer. It checks the simulator, viewer and command tables with cgo disabled. Native test engines live in `refsim/`.

## Changing a command

1. Find the operation in `docs/tcg/commands.md`. Match its Part 3 name and clause in the registry and handler. Check the handles, authorization roles, parameter protection and response shape.
2. Keep the last refusal and the first change visible. Test a successful command and one refusal. Check the full response code and read the affected state with a later command.
3. For a new command, add a valid frame to `tpmsim/conformance/parameter_end_test.go`. Update the command directory, the case in `docs/conformance/parity.md`, the missing-code inventory and the viewer's Part 3 reference. A test link can start as `[TestExample]()`.
4. Run `make update-commands` and review the generated entries. The checks verify names, links and ordering. The command tests establish behavior.

For persistence changes, load an older image. For inspection changes, verify that results are detached and contain no credentials.

## Adding a tool

Use a sibling module for separate dependencies. The path follows the directory. Put executables under `cmd/` and use the smallest public interface that works. For a viewer, start with `inspect`. The simulator has no dependency on its tools.

## Checks

| Command | Scope |
|---|---|
| `make test test-consumer example` | Simulator, viewer, command tables, a separate consumer and working examples |
| `make check-modules vet race fuzz-smoke` | Dependencies, static checks, concurrency and short fuzz runs |
| `make test-reference` | Microsoft software TPM with a C toolchain |
| `make test-swtpm` | Microsoft plus swtpm for platform behavior |
| `make test-fwtpm` | Selected v185 cases with `TPMSIM_FWTPM` set to the local server executable |

Pull requests and pushes to main run the ordinary checks and Microsoft comparisons. Manual and module tag runs also exercise swtpm. The workflow never publishes a module.

## Releasing the modules

For maintainers preparing a release, `v0.1.0` below is an example. Each module has its own tag prefix. The reference suite stays local.

1. Review public signatures, option defaults, inspection fields, wire responses and image compatibility. Document migration steps for incompatible changes. Record the Go and peer versions tested.
2. Run the checks above on a clean checkout. Confirm both product modules include their licenses. Run `make check-core-release` before tagging the simulator, for example `tpmsim/v0.1.0`. Verify that a separate consumer can fetch the exact version.
3. Pin the viewer to that version. Its release check rejects the local replacement used for development.

```sh
go -C tpmaudit mod edit -dropreplace=github.com/dlski/tpmsim/tpmsim -require=github.com/dlski/tpmsim/tpmsim@v0.1.0
go -C tpmaudit mod tidy
make check-modules test-audit test-consumer check-viewer-release
```

4. Commit the reviewed viewer manifest and sums before tagging it, for example `tpmaudit/v0.1.0`. Run `sh tools/test-consumer.sh v0.1.0 v0.1.0` with core then viewer versions. This checks a consumer and installs the CLI without local replacements.

[Guidance for coding agents](AGENTS.md) · [TPM change guide](docs/tcg/working-guide.md) · [Peer setup](refsim/README.md) · [Measured differences](docs/conformance/README.md#differences-by-command)
