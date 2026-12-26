package inspect

// Record kinds. A lifecycle record is a host Reset, Restart or Close, not a
// wire command, and has no command code, handles or session references.
const (
	RecordCommand   = "command"
	RecordLifecycle = "lifecycle"
)

// Lifecycle event names, carried in Record.Lifecycle (and Record.CommandName).
const (
	LifecycleReset   = "reset"
	LifecycleRestart = "restart"
	LifecycleClose   = "close"
)

// Effect kinds carried in Effect.Kind. Effects are sanitized public facts,
// never input bytes, authentication material, private objects or NV contents.
const (
	EffectAllocated       = "allocated"
	EffectCreated         = "created"
	EffectFlushed         = "flushed"
	EffectConsumed        = "consumed"
	EffectContinued       = "continued"
	EffectPolicyDigest    = "policy_digest"
	EffectPCR             = "pcr"
	EffectNVDefined       = "nv_defined"
	EffectNVUndefined     = "nv_undefined"
	EffectNVWritten       = "nv_written"
	EffectContextSaved    = "context_saved"
	EffectContextRestored = "context_restored"
	EffectContextReleased = "context_released"
	EffectNVReadLocked    = "nv_read_locked"
	EffectNVWriteLocked   = "nv_write_locked"
	EffectShutdownClear   = "shutdown_clear"
	EffectShutdownState   = "shutdown_state"
)

// Page is one detached page of trace records. Records are ordered by Cursor
// and contain every retained record after the requested cursor up to the
// requested limit. OldestCursor is the oldest record still stored, not merely
// the first returned record, so a reader can tell that its cursor has expired.
// Missed counts the assigned records between the reader's cursor and the
// oldest retained record. Expired is true when at least one such record was
// lost from the ring. Closed is true after Close while the last retained view
// remains available.
type Page struct {
	Stream       string // same open instance as Observation.Stream
	Enabled      bool
	Closed       bool
	Expired      bool
	OldestCursor uint64
	LatestCursor uint64
	Missed       uint64
	Records      []Record
}

// Record is one compact observation of a dispatched command frame or a host
// lifecycle event. It carries only public summaries, never raw command or
// response bytes, authorization data, nonces, secrets or raw error text.
type Record struct {
	// Cursor is the device-local observation order, starting at 1 on each
	// fresh open. It is independent of Request.Seq.
	Cursor uint64

	// Kind is RecordCommand or RecordLifecycle.
	Kind string

	// Lifecycle is LifecycleReset, LifecycleRestart or LifecycleClose for a
	// lifecycle record, and empty for a wire command.
	Lifecycle string

	// Command is the raw TPM command code when the header carried one, else 0.
	Command uint32

	// CommandName is the known command name, a bounded unknown-command name, a
	// lifecycle name, or "malformed" for a frame shorter than a header.
	CommandName string

	// Seq is Request.Seq when dispatch assigned one, else 0. Framing
	// rejections and lifecycle records have no sequence.
	Seq uint64

	// Handles are the known handle-area values, bounded.
	Handles []uint32
	// HandleLifetimes parallels Handles at command entry. Zero denotes a
	// permanent, unknown or otherwise untracked handle.
	HandleLifetimes []uint64

	// Sessions lists distinct session references from command handles,
	// authorization areas and saved contexts. A reference does not establish
	// an authorization role. Use Lifetime to distinguish reused handles.
	Sessions []SessionRef

	// RequestLen and ResponseLen are the frame byte lengths.
	RequestLen  int
	ResponseLen int

	// RC is the raw TPM response code carried in the response header.
	RC uint32

	// ClockMS is the simulated device clock at the end of the record.
	ClockMS uint64

	// HostTiming reports whether the host timing fields were measured for this
	// record. The source must explicitly opt in to host timing.
	HostTiming bool
	// HostStartNS is the monotonic host offset in nanoseconds from the traced
	// Open to command start, or to lifecycle commit. It is independent of the
	// simulated device clock.
	HostStartNS int64
	// HostDurationNS is the nonnegative host dispatch duration in nanoseconds.
	// It is zero for lifecycle records.
	HostDurationNS int64

	// Faults are the labels of faults that fired for this command, in order.
	Faults []string

	// Effects are the sanitized public state changes observed while the record
	// ran, in order. Handler effects remain present even when response
	// authorization later fails.
	Effects []Effect

	// Truncated reports that a fixed bound on handles, sessions, faults,
	// effects or copied bytes was reached.
	Truncated bool
}

// SessionRef identifies one session reference by handle and observation
// lifetime. Lifetime is 0 for handles without an instance lifetime.
type SessionRef struct {
	Handle   uint32
	Lifetime uint64
}

// Effect is one sanitized public state change. Only the fields relevant to
// Kind are set. Name is a public object or NV Name; Digest is a public policy
// digest or PCR value. NV contents and authorization values never appear.
type Effect struct {
	Kind           string
	Handle         uint32
	Lifetime       uint64
	ParentLifetime uint64
	Name           []byte
	Digest         []byte
	Bank           uint16
	PCRIndex       int
	NVIndex        uint32
	NVOffset       uint32
	NVLength       uint32
	NVSize         uint16
}
