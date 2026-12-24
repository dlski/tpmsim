# How a command changes a simulated chip

[TCG baseline](#tcg) · [Packages](#package-boundaries) · [Protected NV write](#follow-one-protected-nv-write) · [State lifetimes](#why-the-same-handle-can-mean-something-else) · [Host callbacks](#host-callbacks-and-inspection) · [ML-KEM](mlkem.md) · [ML-DSA](mldsa.md) · [PQC architecture review](pqc-review.md) · [Digest commands](digest.md) · [P5–P8 status](pqc-next.md) · [Original PQC plan](pqc-plan.md)

Start with [the command directory](../tcg/commands.md). Pick a command and keep its Part 3 handle table next to [the Go registry](../../tpmsim/registry.go). Each row selects a handler, its handle count, the positions that require authorization and the profile that exposes it.

<a id="tcg"></a>

## TCG architecture baseline

Follow the TPM Library's sequence of decisions when reading or changing the Go code. The published baseline is **[TPM Library v185 and errata](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)**. [Part 1 §2.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=18) points to the C reference code that superseded the old Part 4. [§5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=32) explains which results clients must see and why comparable subsystem boundaries make tests useful. [§8.2, Figure 2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=39) illustrates a successful command. Several orders of checks can be valid on a request containing more than one error. Use a single invalid input when checking a specific response code.

For a concrete implementation, read the [TCG architecture and diagram](https://github.com/TrustedComputingGroup/TPM/blob/V184.1/docs/architecture/Library.Architecture.md), [code layout](https://github.com/TrustedComputingGroup/TPM/blob/V184.1/docs/BuildSystems/CodeLayout.md) and [implementation notes](https://github.com/TrustedComputingGroup/TPM/blob/V184.1/docs/architecture/Introduction.md#status-of-this-documentation). The following C links use the **[V185.preview source tag](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/docs/architecture/Library.Architecture.md)**. Treat those files as design examples. The [executable comparison](../../refsim/README.md) uses a separately versioned Microsoft engine.

| TCG boundary | What crosses it in Go | Decision that stays inside |
|---|---|---|
| Protocol → core | [Send or Write](../../tpmsim/transport.go) hands one serialized frame to [dispatch](../../tpmsim/dispatch.go). | The transport owns delivery and pending reads. The core decides whether the command may execute. |
| Core → platform | [Time and entropy providers](../../tpmsim/api.go) supply values. [File storage](../../tpmsim/state_file.go) publishes an encoded image. Compare the [services requested by the core](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/TPMCmd/tpm/include/platform_interface/tpm_to_platform_interface.h). | The device accounts for elapsed time, validates the state and decides when a transition takes effect. |
| Platform → core | [Open, Reset and Restart](../../tpmsim/lifecycle.go) are host entry points. Compare the [signals accepted by the core](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/TPMCmd/tpm/include/platform_interface/platform_to_tpm_interface.h). | The host initiates a transition. [Startup](../../tpmsim/startup.go) owns counters and fresh state, while [resume](../../tpmsim/resume.go) owns retention. |
| Core → algorithms | [Hash choice](../../tpmsim/internal/alg/hash.go), [session cipher](../../tpmsim/internal/alg/session_cipher.go) and [key derivation](../../tpmsim/internal/keygen/derive.go) receive explicit inputs. | TPM rules select eligible schemes, bind Names and choose key lifetimes. Algorithm code needs no access to the device lock or handle table. |
| Device → observer | [Capture](../../tpmsim/inspect.go) copies public data and recent trace records at the same command boundary. | The device retains secrets and live state. Viewers and other consumers sort, display and navigate detached data. |

The platform **profile** selects a command set. TCG's platform **layer** supplies services such as entropy and time. Either profile uses the same service boundaries.

### Read the command processor beside the C reference

Open [ExecuteCommand](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/TPMCmd/tpm/src/main/ExecCommand.c) alongside [dispatch.go](../../tpmsim/dispatch.go). Pick [NV_Write](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=354) as the action. Its two handles are the authority and the index. The earlier, shared processing determines whether this action can ever see the requested bytes.

| Stage | Go path | What to verify |
|---|---|---|
| Header and handles | `dispatchFrame` → [registry](../../tpmsim/registry.go) → [request decoding](../../tpmsim/request.go) | [Part 3 §§5.2–5.5](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=28). Split handles, sessions and parameters once. A valid session tag on a command prohibiting sessions returns AUTH_CONTEXT. An unknown tag returns BAD_TAG. |
| Access | `handle` → [handle checks and authorization](../../tpmsim/authorization.go) → [session layout and MAC](../../tpmsim/session_protection.go) | [Part 1 §§15.7–15.8](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=106). Use the original Names and transmitted parameter bytes. A trial policy session computes a digest and cannot authorize an entity. |
| Prepare | [Session audit](../../tpmsim/audit_session.go) → [command audit](../../tpmsim/command_audit.go) → `decryptRequest` → `prepareResponseNonces` in the platform profile | [Part 1 §18](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=155). Only an eligible first parameter can be protected. Snapshot inputs for audit before exposing plaintext. |
| Action | `c.spec.run` → [cmdNVWrite](../../tpmsim/nv.go) → `writeNV` | Compare [NV_Write.c](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/TPMCmd/tpm/src/command/NVStorage/NV_Write.c). Locate the last possible rejection and the first effect. A reusable reader takes its field position from the command. [Part 2, Table 15](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=55) defines how that position is reported. |
| Return | `encryptResponse` → `commitAudit` → `commitCommandAudit` → [responseAuth](../../tpmsim/response.go) → [traceFinish](../../tpmsim/trace.go) | Use protected response parameters for audit and response authentication. Session audit belongs to the TPM. Diagnostic tracing is a separate host option. |

The registry distinguishes three concepts. `auth` lists zero-based handle positions in authorization order. `firstRole` records an ADMIN or DUP exception to the usual USER role. `sessionHandle` is a one-based slot in the handle area, with zero meaning absent. A session passed there is independent of permission to send a session area. For example, ContextSave can name a session in its first handle, while its `noSessions` flag forbids an authorization area. Parameter protection flags never grant authority.

For the failure path, read [Part 1 §36.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=265). Check state preservation, including the qualifications for dictionary attack accounting, self-test and NV failures. [The nonce failure tests](../../tpmsim/conformance/trace_test.go) pin an enrollment compatibility exception explained below. [The command rules](../../tpmsim/command_rules_test.go) and [client tests](../../tpmsim/conformance/command_boundaries_test.go) check session admission, error positions and the transition between clock epochs.

## Package boundaries

See [State ownership](ownership.md) for how to divide a change between an individual resource, an inventory and the device.

The three Go modules are siblings. The library owns a device, the viewer reads it and the reference harness compares command results. The terminal example and command index tool run from the repository root.

```mermaid
flowchart TD
    Test[Client tests and tpmsimtest] --> D[tpmsim host API]
    Demo[tpmaudit demo] --> D
    Demo --> Viewer[tpmaudit handler]
    Viewer --> I[inspect records]
    R[refsim comparisons] --> D
    R --> MS[Microsoft software TPM]
    D --> I
    D --> E[Device lock and state]
    E --> W[wire]
    E --> P[policy]
    E --> A[alg]
    P --> A
    W --> A
    E --> K[keygen and ekcert]
    E --> F[image]
    E --> T[trace]
```

The [device](../../tpmsim/device.go) owns the lock, resource tables and policy sessions. Each [command handler](../../tpmsim/registry.go) can see private state while the command holds that lock. An operation that only needs explicit values can live in an internal package. None of those packages imports the device.

| Internal package | Responsibility | Decision retained by the device |
|---|---|---|
| [wire](../../tpmsim/internal/wire/codec.go) | Read and write bounded TPM fields, preserve the first read error and encode [return codes](../../tpmsim/internal/wire/response_code.go). | Which parameter to blame and when to refuse a command. |
| [alg](../../tpmsim/internal/alg/hash.go) | Resolve TPM hash IDs and apply the [session parameter cipher](../../tpmsim/internal/alg/session_cipher.go). | Which scheme and session are eligible, and when nonces advance. |
| [policy](../../tpmsim/internal/policy/compare.go) | Compare operands and hash arguments shared by PolicyNV and PolicyCounterTimer. | Resource access, trial behavior and session digest changes. |
| [image](../../tpmsim/internal/image/codec.go) | Encode and verify the length and checksum around a trusted state payload. | Which fields persist, selection of image version and valid restore transitions. |
| [trace](../../tpmsim/internal/trace/ring.go) | Bound storage, advance cursors and copy pages across a ring wrap. | Which [effects](../../tpmsim/trace_effects.go) are public and when a record is complete. |
| [keygen](../../tpmsim/internal/keygen/derive.go) | Reproduce synthetic keys for a seed, label and key type. | Hierarchy identity and key lifetime. |
| [ekcert](../../tpmsim/internal/ekcert/cert.go) | Issue synthetic endorsement certificates and revocation material. | Which endorsement keys and issuer the device owns. |

The public [inspect](../../tpmsim/inspect/inspect.go) package describes detached records. The viewer can consume those records without linking the engine. [tpmsimtest](../../tpmsim/tpmsimtest/new.go) provides automatic cleanup for Go tests.

## Tools outside the device

The optional [tpmaudit module](../../tpmaudit/README.md) consumes snapshots and trace pages. Its demo opens a device in the same process, but the handler only receives a read interface. [refsim](../../refsim/README.md) is a test-only module. It runs the library and an independent reference engine, then checks command outcomes. Both tools import the core in one direction. Installing the simulator alone brings in neither the web viewer nor the native reference engine.

## Follow one protected NV write

```mermaid
sequenceDiagram
    participant C as go-tpm
    participant D as Device
    participant N as NV_Write
    participant H as Trace history
    C->>D: Frame and session authorization
    D->>D: Validate handles and check transmitted bytes
    D->>D: Decrypt and prepare platform response nonces
    D->>N: Plain parameters
    alt Permission, lock or range refusal
        N-->>D: Return code
    else Valid ordinary index
        N->>N: Write bytes and set WRITTEN
        N-->>D: Success
        D->>D: Protect response and commit session state
    end
    D->>H: Complete record under the device lock
    D-->>C: Response
```

A client wants to change four bytes of an ordinary nonvolatile index. It must name an authorizing entity, the target index, the data and the offset. A protected request can encrypt the data while leaving the two-byte length visible.

1. **Enter once.** [The transport](../../tpmsim/transport.go) takes the device lock. [dispatchFrame](../../tpmsim/dispatch.go) checks the tag and frame size and selects the registered handler. It bounds handle and session parsing before handing a command context to `handle`.
2. **Identify the caller.** [Authorization](../../tpmsim/authorization.go) resolves the entity at the registered position. A handle is a slot that can be reused. Its Name binds authorization to the entity. [Session protection](../../tpmsim/session_protection.go) verifies the transmitted parameters before using plaintext. A policy session can also restrict the command, name or parameter digest.
3. **Apply the operation.** [cmdNVWrite](../../tpmsim/nv.go) checks the selected index, permission, locks, transfer bounds and data kind. A counter, bit field or extend index needs its own update command. An ordinary write to one of them returns `0x82`. On success a first write marks the index written, which changes the public Name used in later authorizations.
4. **Finish the exchange.** [The command path](../../tpmsim/dispatch.go) builds the response, protects the eligible parameter and returns session authorization. In the platform profile, fresh response nonce generation precedes the state-changing step. Enrollment preserves the older order, so a failed response can follow a completed action.
5. **Observe at a boundary.** [Trace records](../../tpmsim/trace.go) keep the return code and public effects. `Capture` takes a consistent snapshot and trace tail. Read both when diagnosing a failure. The trace omits private bytes, and the bounded ring can discard earlier records.

### When the reply uses a different credential

[Request verification](../../tpmsim/session_protection.go) decides whether a session includes the entity's authorization value while the original Name and binding are available. The [command](../../tpmsim/request.go) keeps this decision separate from the value itself. The action updates the affected slot only after its last possible refusal. [Response authentication](../../tpmsim/response.go) combines that slot with the session key when required.

| Action | Credential for the response, if required |
|---|---|
| [HierarchyChangeAuth](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=287) and [NV_ChangeAuth](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=369) | The replacement is already active. |
| [Clear](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=283) | Lockout contributes an empty value. Platform authorization remains unchanged. |
| [NV_UndefineSpaceSpecial](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=349) | The removed index contributes an empty value. The second session still represents the platform. |
| [ObjectChangeAuth](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=82) | The loaded object retains the original value. The new private blob takes effect when loaded. |

[The credential tests](../../tpmsim/conformance/credential_response_test.go) validate the response and then authorize a second operation. This distinguishes a failed operation from a committed change whose reply the client cannot validate.

### Which credential is locked?

The platform follows [Part 1 §§16.8.2–4](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=147). Read [authFailure](../../tpmsim/authorization.go) and [daState.failProtected, advance and updateLockout](../../tpmsim/dictionary_attack.go) alongside the [parameter command](../../tpmsim/da_parameters.go). A failed authorization for a protected object increments `failedTries` and restarts the interval until its next decrement. The count remains visible through `TPM_PT_LOCKOUT_COUNTER` even while the object is locked. The inspector reports it as `FailureCount`. Its `LockoutCounterMS` is a duration.

For example, set `maxTries = 2`, `recoveryTime = 5` and `lockoutRecovery = 9`. After the second failure even the right password returns `TPM_RC_LOCKOUT`. Five seconds without another failure reduces the count to one and allows that password again. The nine-second delay applies only to a failed attempt with `lockoutAuth`. A successful `DictionaryAttackLockReset` clears ordinary failures immediately. A zero threshold still blocks protected use. [The same lockout rule](../../refsim/protected_policy_lockout_test.go) applies when a policy requires the protected credential through PolicyAuthValue or PolicyPassword. A policy that needs no credential can still authorize its operation. [Controlled clock tests](../../tpmsim/da_parameters_test.go) cover interval changes and earlier host images.

### When a measurement invalidates a policy

[The shared extension loop](../../tpmsim/pcr.go) runs after the complete input and locality checks for PCR_Extend, PCR_Event and EventSequenceComplete. Applying a SHA-256 digest and a SHA-384 digest to PCR 16 changes two banks, emits two effects when tracing is enabled and advances the counter by two. A null handle leaves the counter alone. PCR_Reset has its own single increment rule. See [Part 3 §§22.1–22.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=192).

An empty list of digests supplied to PCR_Extend changes no measurements. An empty selection supplied to [PolicyPCR](../../tpmsim/boot_policy.go) still updates the policy digest and records the generation in a live session. Clear changes that generation even though the measurements survive. The next assertion then reports PCR_CHANGED. [Follow both paths in the client tests](../../tpmsim/conformance/pcr_generation_test.go).

### Which audit trail answers the question?

For a caller debugging a refusal, use the bounded host trace. For evidence about one session, use GetSessionAuditDigest. For evidence about a configured set of command codes across callers, use [command audit](../../tpmsim/command_audit.go).

1. SetCommandCodeAuditStatus selects the commands. Read back TPM_CAP_AUDIT_COMMANDS. The default list contains the configuration command itself. Changing the hash separately starts with an empty digest.
2. [Dispatch](../../tpmsim/dispatch.go) captures the command hash over the code, Names and wire parameters before decryption. After a successful action it hashes the protected response parameters with the success code and command code. It extends the digest with both hashes. The first entry in a new sequence advances the counter.
3. GetCommandAuditDigest includes the counter, current digest and a hash of the ordered command codes. A NULL signer leaves the sequence open. Signing closes it. If the read itself is selected, it enters the digest after the report is constructed. See the [independent host calculation](../../refsim/command_audit_test.go).
4. The live digest survives an in-place Restart or Resume. Reset starts a fresh sequence. [Clear](../conformance/README.md#command-audit-across-transitions) resets the counter while leaving the active log intact. A [saved image](../../tpmsim/state_image.go) retains configuration and counter only. Non-default audit state requires version 5. Images from versions 2 through 4 start with the default selection and SHA-512.

Two other decisions also span commands. [PolicyPhysicalPresence](../../tpmsim/policy_assert.go) records an assertion whose effect is checked at authorization. [NV_GlobalWriteLock](../../tpmsim/nv_lock.go) locks participating indices immediately. Check each index's WRITTEN and WRITEDEFINE attributes when tracing a later startup.

## Where changes take effect

The [NV write walkthrough](ownership.md#worked-example--an-nv-write) shows how a handler reaches its first effect. Use the [action table](implementation-plan/actions.md) to start the same review for any command.

| Question | Follow the transition |
|---|---|
| Can a sequence take the last key slot? | [objectSlots](../../tpmsim/object_slots.go) shares the transient namespace. A key saved under a persistent handle lives in a separate map. Installation gives the loaded instance its observation lifetime. |
| Can a saved session's handle be reused? | [sessionSlots](../../tpmsim/session_slots.go) checks the [saved reservations](../../tpmsim/context.go) before allocation. Saving frees memory while retaining the reservation. Loading consumes that reservation. |
| What if a hierarchy becomes unavailable? | [HierarchyControl](../../tpmsim/hierarchy.go) selects the authority, changes the startup switch and coordinates flushing. Clear control and non-platform credentials live in persistent hierarchy state. |
| Who owns a PCR value? | [pcrState](../../tpmsim/pcr.go) changes active banks and generation together. The [allocation command](../../tpmsim/pcr_allocate.go) changes the allocation applied at startup. |
| Who counts a failed credential? | [Authorization](../../tpmsim/authorization.go) identifies the affected credential. [DA state](../../tpmsim/dictionary_attack.go) updates its counters. The command can fail while these effects remain. |

## Why the same handle can mean something else

The object behind a transient handle disappears when it is flushed. A later object can reuse the number. Use the observation stream and lifetime identifier together when correlating a trace with a snapshot. A new Open creates a new stream. If a reader has fallen behind the ring, the trace page reports missed records.

| State owner in [TPM](../../tpmsim/device.go) | Examples | Boundary |
|---|---|---|
| `device` | Hierarchy identity, NV definitions, persistent objects | Encoded into the image. Clear and hierarchy operations can selectively replace material. |
| `startup` | Loaded objects, sessions, PCR state and saved-session reservations | Every startup drops loaded slots. The preceding shutdown determines which saved resources survive. |
| `life` | Clock accounting, shutdown marker and frozen close image | Controls transitions and the image returned after close. |
| `derived`, `tests` | Cached fixture material and injected faults | Runtime helpers with separate ownership from serialized device state. |
| `obs`, `rw` | Observation ring and pending byte-stream response | Per open device. Neither substitutes for persistent state. |

[Lifecycle code](../../tpmsim/lifecycle.go) owns Open, Reset, Restart and Close. A failed save leaves the device open for retry. A successful Close freezes its image. A later State call can retrieve that image, while Reset returns ErrClosed. On an open platform device, Restart performs a clear startup after a state-saving shutdown. A paired `Shutdown(STATE)` and `Startup(STATE)` on the same platform instance takes the [resume path](../../tpmsim/resume.go). An eligible saved session can load once. An object context can load repeatedly while its parentage and epoch remain valid. [The regression test](../../tpmsim/resume_context_test.go) checks both outcomes.

### Which resource does ContextLoad restore?

[ContextSave](../../tpmsim/context.go) protects the resource kind, hierarchy and sequence number along with the opaque payload. ContextLoad authenticates them before choosing a decoder. [Object restoration](../../tpmsim/context_object.go) prepares a detached resource and publishes it only after successful decoding. The device assigns a fresh observation lifetime at that point.

| Saved resource | Restored state | What happens to the original |
|---|---|---|
| Private object | A complete object with the original Name and authorization | Stays loaded |
| Public-only key | The public area is validated again. Its Qualified Name equals its Name and it still cannot sign. | Stays loaded |
| [Streaming sequence](../../tpmsim/context_sequence.go) | Running hash, HMAC or event bank states, authorization and the first-block ticket decision | Stays loaded. The two copies can process different suffixes. |
| Session | The saved policy and timing data return to the reserved handle | Saving frees its loaded slot. Successful restore consumes its reservation. |

Resumable HMAC uses [two standard Go hash states](../../tpmsim/internal/alg/hmac_state.go) initialized according to [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104#section-2). Both states are sensitive. They travel inside the protected context. The serialized size stays independent of stream length. The host image format is unchanged and excludes these transient resources. [Tests cover independent completion and a failed restore followed by retry](../../tpmsim/conformance/context_stream_test.go).

### Which clock and which resources survive?

Compare [Part 1 §9.2](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=63), [§§33.2–33.3](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=236), [§34.4](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=255) and the reference [persistent, orderly, state-clear and state-reset structures](https://github.com/TrustedComputingGroup/TPM/blob/V185.preview/TPMCmd/tpm/include/private/Global.h#L690). Go groups fields by the lifetime used by this simulator. The transition determines which values survive.

| Path | Clock and recovery timers | Time and policy time | Live resources |
|---|---|---|---|
| Host Reset or CLEAR → CLEAR | Account for the old interval once. Advance the reset count. | Both start at zero. | Rebuild PCRs and discard loaded objects, sessions and saved-session reservations. |
| Host Restart or STATE → CLEAR | Account for the old interval once. Advance the restart count. | Time starts at zero. Keep saved deadlines. New absolute timeouts use this start. | Rebuild PCRs and advance their generation. Drop loaded slots and saved stClear objects. Retain the null seed and proof, ordinary saved objects and saved sessions. |
| STATE → STATE on the open device | Wire entry already accounted for time. Advance the restart count. | Time returns to zero. Policy time continues for saved sessions. | Keep the null seed and proof, reservations, saved objects including stClear, and PCRs 0–15. Rebuild PCRs 16–23. Drop loaded objects and sessions. |
| Failed host start | The old epoch remains usable. A retry accounts for the pending interval. | No new epoch is visible. | No loaded resource has been dropped. |
| Reopen an exported image | Recover persistent data and establish a new host time baseline. | A fresh start clears both. | No live sessions, trace history or pending response crosses the image boundary. |

These are the platform rules. The enrollment profile retains its original fresh-start behavior. [Part 1 §27](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf#page=213) explains saved context lifetimes. On restart [commitStart](../../tpmsim/startup.go) records the last object save sequence. [ContextLoad](../../tpmsim/context.go) authenticates the header first, then refuses a saved stClear object at or below that sequence. New stClear saves work until the next clear startup. Reset retires the whole context epoch.

A restored policy can have the same digest and still fail its next PCR assertion. For example, on restart a register containing zeros may return to zeros, but its generation advances. The [cross-engine test](../../refsim/lifecycle_test.go) checks the saved policy digest and then requires `TPM_RC_PCR_CHANGED`.

Consider an eight-second pause before Reset. [The host path](../../tpmsim/lifecycle.go) prepares a null seed, folds those seconds into the old epoch and calls `commitStart`. Clock retains eight seconds, while a three-second [PolicySecret timeout](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=210) with no nonce starts with zero elapsed seconds. Reading Clock before Reset must leave this outcome unchanged. A supplied nonce instead ties expiration to session start. A saved session restored after eight seconds on Restart cannot renew its three-second allowance. [The regression test](../../tpmsim/conformance/command_boundaries_test.go) exercises both host calls and both matching wire paths.

### Host callbacks and inspection

The device serializes command processing. `Fault.Match` receives a private request copy synchronously under the lock. Clock and entropy providers can also run under the lock. Keep these functions bounded. Calling the same TPM from them, including removing a fault, taking a snapshot or sending a command, can deadlock. Observe after the command returns. Use `Capture` when state and trace must agree, or `TraceAfter` to page forward. Never hand a state image or the live device to an untrusted observer.

While a platform device awaits Startup, intervening commands cannot consume faults, including a simulated reset on an unknown command. The two NV fault modes cover every enabled [Part 3 §31 operation](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf#page=346), including locks, typed writes and certification. A policy command that names an NV index remains a policy operation. A command that may cause an orderly NV update can have the [TPMA_CC.nv bit](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf#page=112) without being an NV command. These distinctions keep test failures independent of capability reporting.

## Following a restart

[Manufacture](../../tpmsim/manufacture.go) creates a fresh identity. Reopening an existing device instead checks [the envelope](../../tpmsim/internal/image/codec.go), validates [the state schema](../../tpmsim/state_image.go) and performs the selected [startup transition](../../tpmsim/startup.go). The checksum detects damage. A state file still contains secrets and must come from a trusted source.

On close, the [host file writer](../../tpmsim/state_file.go) writes a temporary file and renames it into place. A failure leaves the device available for retry. The [failure and recovery tests](../../tpmsim/architecture_test.go) check that no close event becomes visible on that path. The [file tests](../../tpmsim/conformance/state_path_test.go) observe the last published bytes before Close, block a rename, retry publication and reject a damaged checkpoint even with a valid fallback image.

## Distinguish the artifacts

- A [child private area](../../tpmsim/private_area.go) is a locally wrapped blob. Its binding includes hierarchy, parent and child public area. A caller still needs the proper parent to Load it.
- A [context](../../tpmsim/context.go) saves a live resource with lifetime restrictions. It cannot replace a device image.
- A [device image](../../tpmsim/state_image.go) contains sensitive state for the next Open. Only load trusted images. External rollback of an image is outside the simulator's protection.
- A [duplicate](../../tpmsim/mobility.go) transfers an eligible object to another storage parent. Use Duplicate and Import for the supported interoperable profile. Prove continuity by verifying a fresh signature against the original public key.
- [Endorsement fixtures](../../tpmsim/collateral.go) contain detached public data. A mismatch fixture is a negative test case. The consumer chooses its own case names, trust policy and expected verdict.

## Change one rule

The [state ownership implementation plan](implementation-plan/README.md) records the reviewed sequence, worker assignments and acceptance checks for the current refactor.

The [TCG working guide](../tcg/working-guide.md) maps Parts 1–3 to the code and walks through review cases for rules used by multiple commands.

For a new command, put the registry entry beside its Part 3 neighbors and state the authorizing positions. Follow the existing order from decode through authorization to the first effect. Add a successful client exchange and a refusal that checks the resulting state. Test discovery and both profiles. Keep shared encoding in [codec.go](../../tpmsim/internal/wire/codec.go) and [parse.go](../../tpmsim/internal/wire/parse.go), and keep policy-specific decisions in the handler. For an error, test the full return code, which argument it identifies and which resources remain usable. For a profile difference, state the compatibility reason in the [scope document](../conformance/README.md). A separate package is worthwhile when it can take explicit inputs and produce a result without borrowing the live device.
