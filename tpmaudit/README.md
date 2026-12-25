# tpmsim audit view

**For developers debugging a TPM client.** Use the browser to find a refused command, see which key or session it used and inspect the device’s current public state. The viewer is read-only and has no authentication. Keep it on a trusted loopback connection.

## Watch commands in a browser

From the repository root with Go 1.27 or newer, run `go -C tpmaudit run ./examples/live`. The browser opens and the commands finish in about five seconds. Start at **#008 Quote**, then find the earlier read of the same measurement register (PCR 7).

| Events | What happens | What to look for |
|---|---|---|
| #001–002 | Measured boot | A boot event extends SHA-256 PCR 7. A read gets the new value. |
| #003–007 | Enrollment | The client recovers a secret tied to the attestation key using the device’s endorsement key. |
| #008 | Attestation | Quote signs a fresh challenge and a summary of PCR 7. The verifier checks the signature, challenge, selection and digest. |
| #009 | Close | The view stops polling and keeps the final capture until Ctrl-C. |

The example trusts its endorsement key directly. It checks consistency with the earlier read. An application also needs a trusted issuer and an approved boot policy.

Select an event to pause. **Resume** catches up. Use `-open=false` to print the URL or `-interval=1s` to slow down the client.

## Explore a capture in Audit view

- **Overview** shows counts, hierarchies, profile settings and recent commands. On a platform device, check the PCR authorization group and whether it requires a policy. Select a resource to follow it.
- **Trace** previews up to 200 records. Open command history for older retained events. Press `/` and search for `ActivateCredential`, `#8`, `cc:0x147` or `rc:0x148`. Escape clears filters. Red marks a refusal. Read the indicated handle, session or parameter before inspecting the next event.
- **State** shows the snapshot at the capture cursor. Selecting an earlier event shows its details without rewinding the device. A handle can be reused. Follow a key or session by lifetime, such as `L2`, within this device instance. A nonvolatile storage address can also be reused.
- **Keys** show which attributes are on and what they mean together. A restricted signing key can sign TPM attestations. An endorsement certificate label identifies a provisioned slot. It says nothing about certificate validity.
- **PCR banks** group measurements by algorithm. Search `PCR 7` to compare banks or `SHA256 PCR 7` to focus one. Arrow keys move between registers. Muted digits mean all zeros. Copy preserves every byte.

**Event order** gives each event a slot. The live example also records elapsed time. In the platform or enrollment demo below, add `-trace-timing` to enable it. Durations measure dispatch under the device lock. Gaps include time outside dispatch. Select a group to expand it. These timestamps are independent of the simulated TPM clock.

## Follow the platform demo

```sh
go -C tpmaudit run ./cmd/tpmaudit -demo platform
```

Open the printed **Audit view** URL. The commands have already run. Find the counter in nonvolatile (NV) storage. Two increments succeeded, a write lock blocked the third, and a read still succeeded. Follow the active policy from `StartAuthSession` through `PolicyPCR` to `PolicyCommandCode`.

For enrollment, use `go -C tpmaudit run ./cmd/tpmaudit -nv 768` to limit each NV transfer to 768 bytes. Use `-trace=false` for state alone. The pages at `/` and `/supervisor` work without JavaScript.

## Embed the view

In a separate Go project beside the checkout, add both local modules. Run this in the project directory before `go mod tidy`.

```sh
go mod edit -require=github.com/dlski/tpmsim/tpmsim@v0.0.0 -replace=github.com/dlski/tpmsim/tpmsim=../tpmsim/tpmsim
go mod edit -require=github.com/dlski/tpmsim/tpmaudit@v0.0.0 -replace=github.com/dlski/tpmsim/tpmaudit=../tpmsim/tpmaudit
```

Import both packages and `net/http/httptest`. Mount the handler at the server root so its asset links work. This example logs a URL you can inspect while your test is running.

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

The server closes with the test. `Capture` reads the snapshot and trace together. With other sources, check the cursor and loss indicators for gaps. Reopening starts a new stream. The unsigned trace omits private keys, passwords, NV contents and raw frames.

## Working on Audit view

Go embeds the styles, font and native JavaScript modules in `auditui/`. No frontend build is required. `view.js` owns selection and refresh, `rows.js` handles search and navigation, `inventory.js` renders state, and `trace.js` and `timeline.js` render events. From the checkout root, run `make test-audit`.

[Local module setup](../README.md#use-from-another-module) · [Embedding example](example_test.go) · [Demo workload](examples/live/workload.go) · [Font license](auditui/OFL.txt)
