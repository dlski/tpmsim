# tpmsim audit view

Inspect one simulated TPM from a browser. The viewer can read public state and command history. It cannot send commands. Use a trusted loopback connection. There is no authentication and public identifiers may be sensitive.

## Watch commands in a browser

From `tpmaudit/` with Go 1.27 or newer, run `go run ./examples/live`. A browser opens and the example runs once in about five seconds.

| Events | What happens | What to look for |
|---|---|---|
| #001–002 | Measured boot | A boot event extends SHA-256 PCR 7. A read gets the new value. |
| #003–007 | Enrollment | An endorsement key and an attestation key take part in credential activation. The client recovers the original secret. |
| #008 | Attestation | Quote signs a fresh challenge and a summary of PCR 7. The verifier checks the signature, challenge, selection and digest. |
| #009 | Close | The view stops polling and keeps the final capture until Ctrl-C. |

The example trusts its endorsement key directly. It checks consistency with the earlier read. An application also needs a trusted issuer and an approved boot policy.

Select an event to pause. **Resume** catches up. Use `-open=false` to print the URL or `-interval=1s` to slow down the client.

## Explore a capture in Audit view

- **Overview** shows counts, hierarchies, profile settings and recent commands. On a platform device, check the PCR authorization group and whether it requires a policy. Select a resource to follow it.
- **Trace** previews up to 200 records. Open command history for older retained events. Press `/` and search for `ActivateCredential`, `#8`, `cc:0x147` or `rc:0x148`. Escape clears filters. Red marks a refusal. Read the indicated handle, session or parameter before inspecting the next event.
- **State** shows the snapshot at the capture cursor. A handle can be reused. Follow a key or session by lifetime, such as `L2`, within this device instance. An NV address can also be redefined.
- **Keys** show which attributes are on and what they mean together. A restricted signing key can sign TPM attestations. An endorsement certificate label identifies a provisioned slot. It says nothing about certificate validity.
- **PCR banks** group measurements by algorithm. Search `PCR 7` to compare banks or `SHA256 PCR 7` to focus one. Arrow keys move between registers. Muted digits mean all zeros. Copy preserves every byte.

**Event order** gives each event a slot. Add `-trace-timing` for elapsed time. The duration measures dispatch while the simulator holds its lock. Gaps include time spent outside dispatch. Select a group to expand events separated by long pauses. These timestamps are independent of the simulated TPM clock.

## Follow the platform demo

```sh
go run ./cmd/tpmaudit -demo platform
```

Open the printed **Audit view** URL. The commands have already run. Find the NV counter. Two increments succeeded, a write lock blocked the third, and a read still succeeded. Follow the active policy from `StartAuthSession` through `PolicyPCR` to `PolicyCommandCode`.

For enrollment, use `go run ./cmd/tpmaudit -nv 768` to limit each NV transfer to 768 bytes. Use `-trace=false` for state alone. The pages at `/` and `/supervisor` work without JavaScript.

## Embed the view

Mount `tpmaudit.Handler(device)` at the root of a dedicated server. All links and assets are root-relative. In a Go test, use `net/http/httptest` to bind a local port.

```go
device, err := tpmsim.NewBuilder().Trace(128).Open()
if err != nil {
    t.Fatal(err)
}
defer device.Close()
server := httptest.NewServer(tpmaudit.Handler(device))
defer server.Close()
t.Log(server.URL + "/audit")
```

The server lasts as long as the test. The handler prefers `Capture` for a snapshot and trace from one command boundary. Sources with separate reads can show different instants. Check the cursor and loss indicators. Reopening starts a new stream. No private keys, authorization values, NV contents or raw frames are served. The trace is unsigned.

## Working on Audit view

Go embeds the styles, font and native JavaScript modules in `auditui/`. No frontend build is required. `view.js` owns selection and refresh, `rows.js` handles search and navigation, `inventory.js` renders state, and `trace.js` and `timeline.js` render events. Run `CGO_ENABLED=0 go test ./...` here.

[Local module setup](../README.md#use-from-another-module) · [Embedding example](example_test.go) · [Demo workload](examples/live/workload.go) · [Font license](auditui/OFL.txt)
