# tpmaudit

Read-only HTML views of one running [tpmsim](../README.md) device. Embed `github.com/dlski/tpmsim/tpmaudit` in a Go test, or use the included demo. Each demo opens a disposable simulator in its own process. It never opens a physical TPM.

The overview shows hierarchy enablement, Clear availability and lockout recovery. The supervisor connects objects, sessions and policy restrictions to the command history. A session marked **Physical presence required** can build a policy, but this simulator cannot assert presence when the policy is used. A bounded developer trace is unsigned. [Signed session evidence](../tpmsim/conformance/audit_session_test.go) has a separate purpose.

Trace rows retain the numerical return code. For a refusal, look for the parameter, handle or session number and the suggested check. Unknown codes stay visible. The [command catalog](audit_command_refs.go) supplies fallback labels and Part 3 links for the platform profile. [Command audit](../tpmsim/command_audit.go) can produce signed device evidence independently of this viewer.

The handler imports the public [inspection types](../tpmsim/inspect/inspect.go) and Go's standard library. It prefers `Capture(recent)` to read public metadata and the trace tail at one command boundary. Sources that implement only `Snapshot` and `TraceAfter` provide a best-effort view. A new stream starts when the TPM is reopened.

## Watch commands in a browser

From the `tpmaudit` directory with Go 1.27 or newer, run

```sh
go run ./examples/live
```

The [Go example](examples/live/main.go) opens the browser and runs [three connected flows](examples/live/workload.go) once on a disposable simulator. Eight TPM commands take about five seconds with the default 600 ms client interval.

| Events | Application flow | What to inspect |
| --- | --- | --- |
| #001–002 | Measured boot | Extend SHA-256 PCR 7 with an example boot-policy measurement and read it back. |
| #003–007 | Device enrollment | Create an endorsement key and attestation key. Open a policy session and recover a fresh credential bound to the attestation key. |
| #008 | Attestation | Quote PCR 7 with a fresh challenge. The local verifier checks the signature, challenge, selection and digest against the earlier read. |

The example trusts the simulator's endorsement key directly and checks consistency with the measured PCR value. It omits certificate chain validation and comparison to an approved boot policy.

**Complete** means the device has closed (#009) and the viewer has stopped polling. The final quote stays selected. The read-only HTTP server remains available for inspection until Ctrl-C. Selecting an event during the run pauses the view. Choose **Resume** to catch up. Use `-open=false` to print the URL without launching the browser or `-interval=1s` to slow the client down. Run the program again for a new capture.

## Start a single capture

Use Go 1.27 or newer. Run the following in the `tpmaudit` directory. The local `go.mod` resolves the simulator to its sibling `../tpmsim`.

```sh
CGO_ENABLED=0 GOWORK=off go run ./cmd/tpmaudit -nv 768
```

Open the printed **Audit view** URL. The port is chosen automatically. Stop with Ctrl-C. Repeat with `-nv 1024` for the default transfer size, or `-trace=false` for current state only. The demo creates synthetic keys and certificates each time. The exact length of a newly issued certificate can vary.

## Explore a capture in Audit view

Open the printed **/audit** URL. The optional interactive page uses embedded JavaScript, CSS and DM Sans ([license](auditui/OFL.txt)). The original pages at `/` and `/supervisor` remain usable without JavaScript. **Refresh** reads a fresh capture on demand. The enrollment and platform demos finish their commands before the server starts. Embed the handler in a running application to inspect ongoing work.

- **Overview** shows the device, resource counts, EK certificate slots and recent commands from the same capture. Select a resource or command to inspect it. Switching back to **Trace** or **State** restores the last selection and search in that view.
- **Device** groups the same settings on Overview and in State. **Hierarchies** shows current TPM settings. **Profile** shows simulator options. The NV_Read offset row gives the response code for an offset beyond the end of an initialized ordinary index. **Limits** lists the maximum number of PCR indices per bank. Overview counts the registers actually present across all banks.
- **Event order** is the default. Each retained event gets one slot. Red marks a refusal. Gray preserves the position of filtered events. Select a slot or move with the arrow keys. The detail panel shows public request and response metadata. Frame payloads are unavailable.
- **Elapsed time** is optional. Add `-trace-timing` to either demo or use `tpmsim.NewBuilder().Trace(128).With(tpmsim.WithTraceTiming()).Open()`. This measures dispatch under the device lock using a monotonic host clock. It excludes waiting for the lock, transport overhead and caller work. There are no artificial delays. The simulated TPM clock stays separate.
- A gap measures time from the previous recorded dispatch ending to the next start. It cannot explain what a caller did. On long captures, counts group events separated by at least a minute of inactivity. Select a count to expand the group. Nearby counts may combine at the available display width. The view falls back to event order if the time scale is unavailable. Fewer than two events need no strip.
- **Trace** shows up to the latest 200 records. Open command history for older retained records. Search by command, `#8`, handle, lifetime, `cc:0x147` or `rc:0x148`. Press `/` to search and Escape to clear filters. Browser Back restores a previous selection.
- **State** is the snapshot at the displayed cursor. Follow a key or session by lifetime (`L2`) within this open instance. In the enrollment demo, search for `ActivateCredential` and follow the absent AK lifetime. Its handle was reused. NV address history may span several definitions. A related event is a lead to inspect, never proof of cause.

The page fetches a read-only projection at `/audit/capture`. The handler prefers one atomic capture and labels separate reads. It withholds unmatched streams or discontinuous windows. This endpoint serves the embedded page and may evolve with it.

### Read a public area

Select a key under **State**. The **Attributes** matrix has one row per defined TPMA_OBJECT bit in [TCG Part 2 §8.3, table 37](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=95). On and Off are read-only. The effect column accounts for related settings. For example, a restricted signing key can sign TPM attestations. A successful Quote can also identify which key signed it when the trace captured the signing handle’s lifetime.

Expand a row to see its TCG name, bit position and highlighted value in the full 32-bit mask. **Show bits** switches all rows to technical names and values. **Public details** shows identifiers and algorithms. **Activity** follows this lifetime across commands.

For an EK certificate, open **Overview** and select RSA or ECC under **NV indices**. The matrix describes the NV slot. Read and write permissions show which authorizations the index accepts, alongside current locks. **Show bits** decodes the boolean flags in [TPMA_NV, Part 2 §13.4, table 249](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=207). Bits 7–4 encode the NV type under **Public details**. **Activity** follows the NV address, which can be reused. The capture omits certificate bytes and makes no claim about certificate validity.

Use **Field guide** for object Names and policy terminology. For recognized digest-based Names, the shaded two-byte prefix identifies the hash algorithm. **Copy** includes that prefix and the entire digest as uninterrupted hex. PCR values and policy digests also have copy controls.

The embedded explanations work offline. TCG links open the relevant v185 PDF pages in a separate tab only when selected. The command inspector links known operations to their Part 3 request tables. Command references in `audit_command_refs.go` are checked against the [command directory](../docs/tcg/commands.md) in a full checkout.

### Find a PCR by bank and index

Open **State → PCR banks**. Each bank has its own numbered registers. SHA-256 PCR 7 and SHA-384 PCR 7 can hold different values. The hash algorithm identifies the bank, as described in [TCG TPM 2.0 Library Part 1, §8.6.2](https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-1-Architecture_Version-185_pub.pdf#page=59). The grid shows the indices present in the snapshot. Its layout is a viewer convention.

Search for `PCR 7` across banks, or select one with `SHA256 PCR 7`, `TPM_ALG_SHA256 PCR 7` or `0x000B PCR 7`. A solid cell marks the selected register. Lighter cells mark the same index in the other banks. Arrow keys move between registers.

The inspector compares that index across all banks present in the capture. Select a bank name to focus its value and recorded changes. The full digest stays visible as you switch banks. Muted digits mean the entire value is zero. **Copy** includes every byte, including leading zeros.

A dot marks a change recorded for that exact bank and index in the current trace window. An unmarked register may still have been read, quoted or changed outside the window.

## Follow the platform demo

```sh
CGO_ENABLED=0 GOWORK=off go run ./cmd/tpmaudit -demo platform
```

Open the printed `/supervisor` URL. Refresh to capture a new boundary.

1. Select the NV counter. Read from the bottom up. Two increments succeeded, the write lock took effect, the third increment failed with `TPM_RC_NV_LOCKED` and a read still succeeded. The demo checks the value internally. The page shows only public metadata.
2. Select the active policy. Follow `StartAuthSession` → `PolicyPCR` → `PolicyCommandCode`. Compare the recorded PCR generation with the current one. The second policy occupies a saved slot.
3. Clear focus and inspect `EvictControl` and `FlushContext`. The persistent installation survives the removal of its transient source.

The latest 200 records at most appear in the preview. Commands opens the pageable history. Supervisor uses one stream and installation lifetime for keys and sessions. NV links follow an address that can be redefined. A stale selection or detail link yields HTTP 409. A source without a matching stream and cursor can display inventory alone. A refused response can still have effects. No HTTP path sends a TPM command.

## Follow one command in the classic viewer

1. **Overview** reports the effective NV buffer, clock safety flag, start counts, available object and session slots and trace capacity. The safe flag refers to the TPM clock.
2. **Registers** shows the measurement banks and public storage metadata. Locate the RSA endorsement key certificate at `0x01C00002`. With a certificate slightly under 800 bytes, a transfer limit of 768 implies two reads.
3. **Commands** lists the records still in the ring. Filter by `NV_Read`, then clear the filter and find `PolicySecret` and `ActivateCredential`. Open the latter's detail. The first object handle is the attestation key (AK). The second identifies the endorsement key (EK). The demo checks the recovered credential locally.
4. **Policies & sessions** lets you compare the public policy digest with the steps still visible in the history. An expired record cannot be recovered from a digest. A session can be gone from the live device while its earlier effects remain in the trace.
5. **Keys** shows what remains loaded. The demo flushes the AK and reuses the slot. The number in the command is still present, now with another lifetime ID. Follow the earlier lifetime when explaining the activation. IDs start fresh on each open.

## Embed the view

Mount the handler at `/` on a dedicated loopback server. Its links and embedded assets use root-relative URLs.

Import `github.com/dlski/tpmsim/tpmsim` and `github.com/dlski/tpmsim/tpmaudit`. In a separate consumer module, use the [local module instructions](../README.md#use-from-another-module). The [executable example](example_test.go) renders a response in memory without a listening socket.

```go
device, err := tpmsim.NewBuilder().Trace(128).Open()
if err != nil {
    return err
}
defer device.Close()
handler := tpmaudit.Handler(device)
// Serve handler from your local test server while device remains open.
_ = handler
```

Use `Inspect()` instead of `Trace(128)` for snapshots alone. The ring is preallocated, so choose a capacity appropriate for the test. The handler reads [two methods](handler.go) returning owned values from the [inspection package](../tpmsim/inspect/inspect.go). The simulator never imports this viewer. [Page preparation](view.go) and [trace filters](commands.go) work on copies after the device lock is released. [Templates](templates.html) and [styles](style.css) are embedded. The routes accept GET and HEAD and provide no command execution path.

The EK certificate shortcut follows the provisioned NV area. If the area is deleted and the owner reuses its address, the replacement appears as an ordinary NV index. The manufactured key remains visible. Older captures without `ProvisionedEK` show generic NV labels. The flag describes origin only and cannot establish the validity of the stored bytes.

Snapshots and trace pages can come from different instants. Review the cursor and loss indicators before interpreting a gap. Refresh to see changes. A closed instance retains its last public view for callers holding the instance. Restarting the process loses that history. The observer omits private keys, authorization values and stored NV contents. Public identifiers and policies can still be sensitive. This local diagnostic has no authentication or tamper-evident audit guarantee.

## Working on Audit view

Go embeds the [viewer](auditui/) as local assets. The browser loads native JavaScript modules directly from this handler. No package install, build step or external runtime is needed.

| File | Responsibility |
| --- | --- |
| [view.js](auditui/view.js) | Owns the current capture, selection, history, refresh and pause behavior. Passes data and navigation callbacks to renderers. |
| [rows.js](auditui/rows.js) | Matches queries, draws the list and PCR grid, and locates neighboring cells for keyboard navigation. |
| [inventory.js](auditui/inventory.js) and [attributes.js](auditui/attributes.js) | Render Overview and State, including PCR comparisons and the object and NV attribute matrices. |
| [trace.js](auditui/trace.js) and [timeline.js](auditui/timeline.js) | Render one command and the timeline for the capture. |
| [details.js](auditui/details.js) and [ui.js](auditui/ui.js) | Share field formatting, copy controls, TCG references, event labels and DOM construction. |

The page loads styles in order. [style.css](auditui/style.css) defines shared colors, typography, layout, lists and the timeline. [details.css](auditui/details.css) defines shared fields and attribute matrices. [inventory.css](auditui/inventory.css) handles Overview, device groups and PCRs. Keep bank selection styles independent of text size and wrapping.

When adding a module or stylesheet, include its path in [audit.go](audit.go). The route test checks each embedded script and stylesheet. For a visual check, run the platform demo, select SHA-256 PCR 7, and switch through all banks. Each row should stay in place. Only the SHA-256 selection should show the demo’s recorded extend.

## Check the viewer

```sh
CGO_ENABLED=0 GOWORK=off go test -count=1 ./...
CGO_ENABLED=0 GOWORK=off go vet ./...
CGO_ENABLED=1 GOWORK=off go test -race -count=3 -shuffle=on ./...
```

Handler tests inject independent sources. Demo tests use an actual simulator at both transfer sizes, with and without tracing. Go's race detector requires cgo on this host. The ordinary library and executable build with cgo disabled.
