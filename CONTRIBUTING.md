# Contributing

Start with the [command and lifetime walkthrough](docs/architecture/README.md). Keep the core buildable with `CGO_ENABLED=0`. Put external TPMs, viewers and application-specific verdicts in consuming modules.

## Adding a tool

Give a simulator-specific tool its own directory beside `tpmaudit/` and `refsim/` when it needs separate dependencies. The module path follows the directory, and any executable lives under its own `cmd/`. Depend on the narrowest public surface that works. For a read-only tool start with `inspect`. The simulator never imports a tool. Add the module to the appropriate test target and explain its runtime requirements in its README.

The viewer and reference suite resolve the simulator through `../tpmsim` during development. The simulator module itself has no replacements. For the release order and installation check, see [Releasing the modules](#releasing-the-modules).

## Changing a command

Use the [TCG working guide](docs/tcg/working-guide.md) to decide which rules are shared, what belongs in the action and how to verify the next command.

Use [the operation index](docs/tcg/commands.md) to find the Part 3 entry. Keep the same Part 3 section above its [registry entry](tpmsim/registry.go) and in the handler comment. Record handle count, authorization positions and roles, any session handle, allowed protection directions and response handle. Follow the [shared processing order](docs/architecture/README.md#tcg) and leave the first state change visible in the action. Add or reorder the corresponding decision row and Part 3 table link in the index. In the [evidence table](docs/conformance/parity.md), name a test in the same position, describe what it checks and mark which references run it. A new link can start as `[TestExample]()`. Run `make update-commands`. Review the changed profile, handle roles and source location. The check compares documentation with the code. A matching row alone cannot establish that the device implements the standard correctly.

When a command becomes available, add its valid request to the [trailing-byte test](tpmsim/conformance/parameter_end_test.go), remove its row from the [missing command inventory](docs/conformance/command-inventory.md) and refresh the totals. Run `make test-reference` to compare the advertised codes and the inventory. Check the optional peers when refreshing their columns.

## Checks

The [GitHub workflow](.github/workflows/checks.yml) runs the module, pure-Go, example, [consumer](tools/test-consumer.sh), fuzz smoke, vet, race and Microsoft checks on pull requests and pushes to main. Manual runs and module tags also run the swtpm comparisons on macOS and print the Homebrew versions. Review differences against the [reference baseline](docs/conformance/README.md#differences-by-command) if those versions change. The workflow never publishes a module.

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

## Releasing the modules

During v0, review changes to exported signatures, option defaults, inspect fields, wire responses and saved images before each tag. Document incompatible changes and a migration path in the release notes. Prefer a minor version for those changes and keep patch releases compatible. List the tested Go and reference versions and link the [measured differences](docs/conformance/README.md#differences-by-command).

Each [Go module in a subdirectory](https://go.dev/ref/mod#vcs-version) has its own tag prefix. The versions below illustrate a first release. Choose the actual versions when cutting the release.

| Module | Example Git tag | Dependency on the simulator |
|---|---|---|
| `github.com/dlski/tpmsim/tpmsim` | `tpmsim/v0.1.0` | None |
| `github.com/dlski/tpmsim/tpmaudit` | `tpmaudit/v0.1.0` | Pin a published core version for release. |
| `github.com/dlski/tpmsim/refsim` | No release needed | Tests the sibling checkout. Keep its local replacement. |

1. From a clean checkout run `make check-modules test test-consumer vet race fuzz-smoke test-swtpm check-core-release`. Review the command evidence and confirm both product modules include their licenses.
2. Publish the core tag on the tested commit. Verify that a separate project can fetch the exact module version before preparing the viewer.
3. In the viewer, replace the development dependency with the published version. From the repository root, for the example version, run

   ```sh
   GOWORK=off go -C tpmaudit mod edit -dropreplace=github.com/dlski/tpmsim/tpmsim -require=github.com/dlski/tpmsim/tpmsim@v0.1.0
   GOWORK=off go -C tpmaudit mod tidy
   make check-modules test-audit test-consumer check-viewer-release
   ```

   The viewer release check intentionally fails on the development checkout. It checks the module path and direct version pin, rejects replacements and exclusions, and builds against the selected dependency. Run the checks before tagging. The tag workflow can report a problem only after a push.

4. Review and commit the viewer's `go.mod` and `go.sum`. Confirm that `go.mod` has no local replacements. Publish the viewer tag on that commit. Versioned `go install` must resolve the CLI without a sibling checkout.
5. Run `sh tools/test-consumer.sh v0.1.0 v0.1.0` with the core and viewer versions in that order. This builds a disposable external client without replacements, checks the selected versions, exercises the public API and installs the versioned CLI into a temporary directory. The ordinary `make test-consumer` uses both local directories for development.

For work on new core APIs after a release, restore the viewer's local replacement on the development branch. Leave the published tags unchanged.
