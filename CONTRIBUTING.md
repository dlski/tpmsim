# Contributing

Start with the [command and lifetime walkthrough](docs/architecture/README.md). Keep the core buildable with `CGO_ENABLED=0`. Put external TPMs, viewers and application-specific verdicts in consuming modules.

## Adding a tool

Give a simulator-specific tool its own directory beside `tpmaudit/` and `refsim/` when it needs separate dependencies. The module path follows the directory, and any executable lives under its own `cmd/`. Depend on the narrowest public surface that works. For a read-only tool start with `inspect`. The simulator never imports a tool. Add the module to the appropriate test target and explain its runtime requirements in its README.

The viewer and reference suite resolve the simulator through `../tpmsim` during development. The simulator module itself has no replacements. For a release, first publish the simulator, then pin its released version in the viewer, remove the viewer's local replacement and test installation from an independent module.

## Changing a command

Use the [TCG working guide](docs/tcg/working-guide.md) to decide which rules are shared, what belongs in the action and how to verify the next command.

Use [the operation index](docs/tcg/commands.md) to find the Part 3 entry. Keep the same Part 3 section above its [registry entry](tpmsim/registry.go) and in the handler comment. Record handle count, authorization positions and roles, any session handle, allowed protection directions and response handle. Follow the [shared processing order](docs/architecture/README.md#tcg) and leave the first state change visible in the action. Add or reorder the corresponding decision row and Part 3 table link in the index. In the [evidence table](docs/conformance/parity.md), name a test in the same position, describe what it checks and mark which references run it. A new link can start as `[TestExample]()`. Run `make update-commands`. Review the changed profile, handle roles and source location. The check compares documentation with the code. A matching row alone cannot establish that the device implements the standard correctly.

## Checks

From the repository root, `make test` runs the pure-Go suites. `make test-reference` additionally requires a native C toolchain. For changes to startup, PCRs, policies or NV, also run `make test-swtpm` with the [reference setup](refsim/README.md). To run individual modules without make, change into the module directory first.

Run these checks inside `tpmsim/` and `tpmaudit/` using Go 1.27 or newer. The test suite needs no physical TPM. Use a host that supports the Go race detector for the last command.

```sh
go mod tidy -diff
go mod verify
CGO_ENABLED=0 go test -count=1 ./...
CGO_ENABLED=0 go vet ./...
go test -race -shuffle=on ./...
```

For wire or state changes, include an ordinary go-tpm example and a boundary or refusal case. Check the full response code and any visible change. For persistence changes, demonstrate what happens when loading an existing image. For new inspect fields, show that the returned data is detached and contains no credentials.
