// Package inspect defines detached, secret-free observations of a simulated
// TPM. Callers own the returned byte slices. The data types are independent of
// the simulator, client library and HTTP viewer.
package inspect

import "errors"

// ErrDisabled reports that observation was not enabled when the TPM was
// opened. Callers can recognise it with errors.Is.
var ErrDisabled = errors.New("inspect: observation is disabled")

// Session type values use the TPM_SE encoding.
const (
	SessionHMAC   uint16 = 0x00
	SessionPolicy uint16 = 0x01
	SessionTrial  uint16 = 0x03
)

// EKAlg identifies a manufactured endorsement key. Keep the numeric
// values aligned with the simulator when adding templates.
type EKAlg uint8

const (
	EKRSA2048 EKAlg = iota
	EKECCP256

	EKMLKEM768
)

// Snapshot is one detached, read-only projection of a TPM. Each top-level
// group names the lifetime of its fields, so callers can tell what survives a
// start, what belongs to one open instance and what is observation history.
type Snapshot struct {
	// Instance holds fields whose lifetime is one open TPM: from Open until
	// the caller releases the value. A snapshot taken after Close still carries
	// the last state and reports Closed.
	Instance Instance

	// Persistent holds fields whose lifetime survives Reset, Restart and Close
	// followed by reopen (a state image carries them).
	Persistent Persistent

	// Startup shows loaded resources and PCRs. A platform restart keeps
	// saved session reservations and advances the PCR update counter.
	Startup Startup

	// Observation holds fields whose lifetime is one observed open TPM. They
	// are never written to a state image; a fresh Open starts a fresh
	// observation stream.
	Observation Observation
}

// Instance is the per-open state of a TPM.
type Instance struct {
	// Closed is true after Close; Snapshot keeps working in that state.
	Closed bool

	// Profile is the resolved device profile frozen at Open.
	Profile Profile

	// Limits are the effective operational limits for this open instance.
	Limits Limits

	// Algorithms are the enabled algorithms and their capability attributes.
	Algorithms []Algorithm
}

// Profile is the resolved per-instance device profile.
type Profile struct {
	PlatformCommands       bool
	NVBufferMax            int
	NVReadOffsetRangeError bool

	DigestCommands   bool
	PolicyExtensions bool
	PCRAuthMask      uint32 // bit i selects PCR i for both authorization and policy
	MLKEM            bool
	MLDSA            bool
}

// Limits are the effective resource and transfer limits of the instance.
type Limits struct {
	NVBufferMax     int
	NVIndexMax      int
	MaxObjects      int
	MaxSessions     int
	MaxCommandSize  int
	MaxResponseSize int
	MaxContextSize  int
	PCRCount        int
	PCRBanks        []uint16
}

// Algorithm is one enabled TPM algorithm and its raw TPMA_ALGORITHM bits.
type Algorithm struct {
	Alg        uint16
	Attributes uint32
}

// Vendor is the persistent vendor identity restored from manufacture or image.
type Vendor struct {
	Manufacturer    string
	Model           string
	FirmwareVersion uint64
	SpecRevision    uint32
}

// Persistent is state that survives every TPM start and state image.
type Persistent struct {
	PCRPolicyHash uint16
	PCRPolicy     []byte
	ClearDisabled bool
	Vendor        Vendor
	ClockMS       uint64
	ResetCount    uint32
	RestartCount  uint32
	Safe          bool
	Shutdown      uint8 // 0 none, 1 clear, 2 state; the pending marker
	Lockout       Lockout
	EKs           []EK
	NV            []NV
	Objects       []Object // persistent handles, independent of transient capacity
}

// Lockout is the persistent dictionary-attack state. In the platform profile,
// IntervalMS controls failed-try decrements. RecoveryMS applies to lockoutAuth.
// LockoutTimerMS estimates time to leave ordinary lockout. A locked device
// with MaxTries zero has no automatic exit.
type Lockout struct {
	MaxTries               int
	IntervalMS, RecoveryMS uint64
	RecoveryDisabled       bool
	RecoveryRemainingMS    uint64
	FailureCount           int
	LockoutCounterMS       uint64
	LockoutTimerMS         uint64
	InLockout              bool
}

// EK is the metadata of one manufactured endorsement key. Its public area is
// exposed as a structured raw PUBLIC value; its private key and certificate
// bytes are never included.
type EK struct {
	Alg     EKAlg
	NVIndex uint32
	Name    []byte
	Public  Public
}

// Public is a detached TPMT_PUBLIC: Raw is the marshalled public area and the
// remaining fields are its parsed, public summary. AuthPolicy is the required
// public authorization policy digest, if any.
type Public struct {
	Raw        []byte
	Type       uint16
	NameAlg    uint16
	Attributes uint32
	AuthPolicy []byte
	Scheme     uint16
	SchemeHash uint16
	Symmetric  uint16

	PublicKeyBytes int // encoded public key length for ML-KEM and ML-DSA
}

// NV is the metadata of one defined NV index. Raw is the marshalled
// TPMS_NV_PUBLIC. NV contents and authorization values are never included.
type NV struct {
	// ProvisionedEK identifies an area installed for a manufactured EK certificate.
	// It does not attest to the current contents. A redefined index starts false.
	ProvisionedEK bool
	// Kind is TPM_NT. ReadLocked and WriteLocked are the current TPMA_NV status.
	Kind                    uint8
	ReadLocked, WriteLocked bool
	Index                   uint32
	Name                    []byte
	NameAlg                 uint16
	Size                    uint16
	Attributes              uint32
	Written                 bool
	AuthPolicy              []byte
	Raw                     []byte
}

// Startup describes the current volatile state of an open TPM.
type Startup struct {
	Started                                                              bool
	OwnerEnabled, EndorsementEnabled, PlatformEnabled, PlatformNVEnabled bool
	SavedSessions                                                        []SavedSession
	Objects                                                              []Object
	Sessions                                                             []Session
	PCRs                                                                 []PCR
	PCRUpdateCounter                                                     uint32
}

// Object describes a transient or persistent object. Lifetime is assigned on installation
// only while observation is enabled and is never reused for another
// installation in the same open instance, even when Handle is reused.
type Object struct {
	// SequenceAlg is zero for keys and TPM_ALG_NULL for multi-bank events.
	SequenceAlg uint16
	External    bool
	// QualifiedName binds Name to the parent chain. Parent alone is historical
	// and must never be used to infer a live parent after handle reuse.
	QualifiedName  []byte
	Lifetime       uint64
	Handle         uint32
	Name           []byte
	Public         Public
	Parent         uint32
	ParentLifetime uint64
	Hierarchy      uint32
}

// Session is one loaded authorization session. Lifetime follows the same
// per-installation rule as Object. Nonces and authorization values are never
// included; PolicyDigest is the current public policy digest.
type Session struct {
	Auditing, ExclusiveAudit bool
	// Restriction presence only. Auth values and command hashes stay private.
	RequiresPassword, RequiresAuthValue            bool
	HasNameHash, HasTemplateHash, HasParameterHash bool
	Locality                                       uint8
	RequiresPhysicalPresence                       bool
	ChecksNVWritten, NVWritten                     bool
	// Public assertions only. A zero value means the restriction is unset.
	CommandCode, PCRCounter uint32
	HasCPHash, HasDeadline  bool
	// SymmetricBits is the AES-CFB width. Bound identifies a bound HMAC.
	SymmetricBits uint16
	Bound         bool
	Lifetime      uint64
	Handle        uint32
	Type          uint16
	Hash          uint16
	PolicyDigest  []byte
}

// SavedSession is a reserved TPMS_CONTEXT slot, without the protected blob.
// Lifetime identifies the former installation. A reload gets a new lifetime.
type SavedSession struct {
	Handle             uint32
	Sequence, Lifetime uint64
}

// PCR is one PCR value in one bank at the current start.
type PCR struct {
	Bank  uint16
	Index int
	Value []byte
}

// Observation is per-open-instance observation state. Cursor is the trace
// high-water cursor (0 when tracing is off or empty). LastLifetime is the last
// assigned object or session ID. Trace carries the bounded ring status.
type Observation struct {
	// Stream scopes lifetimes and trace cursors. Discard cached joins when this changes.
	Stream       string
	Enabled      bool
	LastLifetime uint64
	Cursor       uint64

	Trace TraceStatus
}

// TraceStatus is the status of the per-instance bounded trace ring.
type TraceStatus struct {
	Enabled      bool
	Capacity     int
	Retained     int
	OldestCursor uint64
	LatestCursor uint64
}
