# tpmsim library

This directory is the complete `example.org/tpmsim` Go module. It runs in process without cgo, a server or a physical TPM. The module path is temporary. Use synthetic data and trusted state images.

```sh
GOWORK=off CGO_ENABLED=0 go test ./...
GOWORK=off go test -run '^Example' .
```

Start with the [examples](example_test.go) for a PCR read and a command trace. [Open](lifecycle.go) selects the enrollment profile. [Builder](builder.go) adds platform commands, inspection and history. Tests can use [tpmsimtest.New](tpmsimtest/new.go) for automatic cleanup.

## Follow one command

1. [Transport](transport.go) locks the device. [Dispatch](dispatch.go) validates the frame and looks up the command in the [Part 3 registry](registry.go).
2. [Request parsing](request.go) retains the original parameter bytes. [Authorization](authorization.go) resolves the handles and verifies the caller before [session protection](session_protection.go) exposes plaintext.
3. A handler such as [NV_Write](nv.go) checks the selected resource and applies the change. [Response handling](response.go) commits session response data.
4. [Trace](trace.go) completes the record before the lock is released. [Capture](inspect.go) copies public state and recent records together for a reader.

[Device](device.go) groups state by lifetime. [Manufacture](manufacture.go) creates the initial identity. [Startup](startup.go) controls reset boundaries. The [state image](state_image.go) selects persistent fields. [File replacement](state_file.go) owns writing the host file.

The [conformance suite](conformance/README.md) exercises the API from a client. Tests beside the handlers can also inspect private state. In the full checkout, see `docs/architecture/README.md` for the design and `docs/tcg/commands.md` for the command-by-command index.
