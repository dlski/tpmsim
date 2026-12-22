package tpmsim

import (
	"crypto"
	"crypto/x509"
	"io"
	"sync"
	"time"

	"example.org/tpmsim/internal/trace"

	"github.com/google/go-tpm/tpm2"
)

// hierarchySeeds holds the three persistent hierarchy seeds.
type hierarchySeeds struct {
	Endorsement []byte
	Owner       []byte
	Platform    []byte
}

// hierarchyProofs holds the secret each hierarchy uses to sign hashcheck and
// creation tickets.
type hierarchyProofs struct {
	Endorsement []byte
	Owner       []byte
	Platform    []byte
}

// daState is the dictionary-attack state.
type daState struct {
	// A failed lockoutAuth disables that credential independently of failedTries.
	RecoveryDisabled  bool
	RecoveryRemaining uint64
	FailureCount      int
	LockoutCounter    uint64 // milliseconds until the next failedTries decrement
	LockoutTimer      uint64 // milliseconds to leave ordinary lockout, zero if indefinite or inactive
	InLockout         bool
}

// nvOrigin follows an installation, even when its handle is later reused.
// Zero is reserved for images written before origin was recorded.
type nvOrigin uint8

const (
	nvUnknown nvOrigin = iota
	nvCommandDefined
	nvProvisionedEK
)

// nvArea is one defined NV index.
type nvArea struct {
	origin  nvOrigin
	Index   tpm2.TPMHandle
	Public  *tpm2.TPMSNVPublic
	Data    []byte
	Written bool
	Auth    []byte
}

// pcrBank is one allocated PCR bank.
type pcrBank struct {
	Alg    tpm2.TPMAlgID
	Digest int
	Values [24][]byte
}

// object is one loaded or persistent object.
type object struct {
	sequence       *sequenceState // A hash sequence occupies a transient slot without a public key.
	external       bool
	clearOnStart   bool   // STClear on this object or any ancestor
	sealed         []byte // sensitive contents of a loaded sealed object only
	Handle         tpm2.TPMHandle
	Public         *tpm2.TPMTPublic
	Area           []byte // marshalled TPMT_PUBLIC
	Name           []byte
	QualifiedName  []byte // owned Qualified Name when the profile enables them
	Auth           []byte
	Priv           crypto.Signer
	Parent         tpm2.TPMHandle
	Hierarchy      tpm2.TPMHandle
	Lifetime       uint64 // observation lifetime ID; 0 when observation is off
	ParentLifetime uint64 // lifetime ID of Parent when it was a loaded object
}

// session is one loaded authorization session.
type session struct {
	Audit      sessionAudit
	Assertions policyAssertions
	SessionKey []byte // derived from salt and/or bind auth. Never projected to inspect.
	BindName   []byte
	BindAuth   []byte
	AESBits    uint16

	Command    tpm2.TPMCC // allowed command after PolicyCommandCode, zero when unset
	PCRCounter uint32     // generation evaluated by a real PolicyPCR
	startedMS  uint64     // TPM time at session creation
	deadlineMS uint64     // earliest PolicySecret expiration, zero when unset
	Handle     tpm2.TPMHandle
	Type       tpm2.TPMSE
	Hash       tpm2.TPMAlgID
	Digest     []byte
	NonceTPM   []byte
	CPHash     []byte // copied command cpHash binding from PolicySecret
	Auth       []byte
	PolicyOK   bool
	Lifetime   uint64 // observation lifetime ID; 0 when observation is off
}

// ekInfo is one manufactured endorsement key.
type ekInfo struct {
	Alg    EKAlg
	Index  tpm2.TPMHandle
	Public crypto.PublicKey
	Area   []byte // marshalled TPMT_PUBLIC with the real unique field
	Name   []byte
	Cert   []byte
	Priv   crypto.Signer
}

// shutdownKind records what the last TPM2_Shutdown asked for.
type shutdownKind int

const (
	shutdownNone shutdownKind = iota
	shutdownClear
	shutdownState
)

// openConfig is what Open copies from Options. It describes the host
// integration, not the device, and changes when the integration changes.
type openConfig struct {
	clock       func() time.Time
	rand        io.Reader
	seed        []byte // nil means "derive nothing; draw keys from rand"
	statePath   string
	vendor      Vendor
	maxObjects  int
	maxSessions int
	ekAlgs      []EKAlg // owned by this TPM, never the caller's slice
}

// persistentState survives every start and is exactly what a state image
// carries. It changes when the device's own semantics change.
type persistentState struct {
	allocation pcrAllocation
	hier       hierarchyState
	daConfig   daParameters
	persistent map[tpm2.TPMHandle]*object
	seeds      hierarchySeeds
	proofs     hierarchyProofs
	ekCA       *CA
	ekRoot     *x509.Certificate
	eks        map[EKAlg]*ekInfo
	nv         nvStore // defined indices and the counter high-water mark
	da         daState
	clockMS    uint64
	resetCount uint32
	restartCnt uint32
}

// startupState contains open-device resources. A restart preserves
// reset-scoped fields, including saved contexts, but drops loaded slots.
type startupState struct {
	exclusiveAudit uint64
	hier           hierarchyStartup
	contexts       contextState
	sessionMS      uint64 // monotonic session time across restarts and resumes
	policyOriginMS uint64 // session time at the most recent Startup(CLEAR)
	nullSeed       []byte
	objects        objectSlots
	sessions       sessionSlots
	pcr            pcrState
	started        bool
}

// lifecycleState governs transitions between starts and between open and
// closed. One owner decides counters, safety and snapshot behaviour.
type lifecycleState struct {
	ratePPM, rateCarry int64
	elapsedMS          uint64     // TPM time since the current power-on, distinct from Clock
	testResult         tpm2.TPMRC // synchronous diagnostic result for this power cycle
	lastRun            time.Time  // high-water mark of the configured clock
	shutdown           shutdownKind
	safe               bool
	closed             bool
	frozen             []byte // the image frozen at Close
}

// derivedState is computed lazily from device state and is never imaged.
type derivedState struct {
	commandList []uint32         // TPMA_CC entries sorted by command code for the frozen profile
	wrongEK     map[EKAlg][]byte // the substitute certificate Vectors reports
}

// testState lives for one open instance and is never imaged.
type testState struct {
	seq    uint64
	faults []*activeFault
	events []Event
}

// observationState lives for one observed open instance and is never imaged.
// Only objects and sessions allocated while enabled consume lifetime IDs, and
// the counter advances monotonically for the life of the open instance so a
// reused handle never aliases an older lifetime. The trace ring is allocated
// only when tracing is enabled and keeps its original capacity.
type observationState struct {
	enabled      bool
	stream       string // opaque per-Open scope for cursors and lifetimes
	nextLifetime uint64
	ring         trace.Ring[traceRecord]
	active       *traceRecord
	traceOrigin  time.Time // monotonic host origin for trace timing; zero for untimed traces
}

// rwState is the one pending RW response, which lasts until it is drained.
type rwState struct {
	pending []byte
	off     int
	has     bool
}

// TPM is one simulated TPM; all its methods are safe for concurrent use.
//
// The state is grouped by lifetime. A reader can tell at a glance what survives
// a start, what a state image carries, and what belongs to one open instance.
type TPM struct {
	mu sync.Mutex

	profile Profile // resolved device profile frozen for this open
	cfg     openConfig
	device  persistentState
	startup startupState
	life    lifecycleState
	derived derivedState
	tests   testState
	obs     observationState // per-open-instance observation; never imaged
	rw      rwState
}
