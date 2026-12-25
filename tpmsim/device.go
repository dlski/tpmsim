package tpmsim

import (
	"crypto"
	"crypto/mlkem"
	"crypto/x509"
	"io"
	"sync"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/trace"
	"github.com/google/go-tpm/tpm2"
)

type hierarchySeeds struct {
	Endorsement []byte
	Owner       []byte
	Platform    []byte
}

// hierarchyProofs binds tickets and saved contexts to their issuing hierarchy.
type hierarchyProofs struct {
	Endorsement []byte
	Owner       []byte
	Platform    []byte
}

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

type nvArea struct {
	origin  nvOrigin
	Index   tpm2.TPMHandle
	Public  *tpm2.TPMSNVPublic
	Data    []byte
	Written bool
	Auth    []byte
}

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
	Public         *tpm2.TPMTPublic // common fields only for ML-KEM and ML-DSA
	Area           []byte           // complete marshalled TPMT_PUBLIC
	Name           []byte
	QualifiedName  []byte // owned Qualified Name when the profile enables them
	Auth           []byte
	Priv           crypto.Signer
	Parent         tpm2.TPMHandle
	Hierarchy      tpm2.TPMHandle
	Lifetime       uint64 // observation lifetime ID; 0 when observation is off
	ParentLifetime uint64 // lifetime ID of Parent when it was a loaded object

	// PQC key material. For ML-KEM, Priv stays nil even on a private object.
	kem *mlkem.DecapsulationKey768
}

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

type shutdownKind int

const (
	shutdownNone shutdownKind = iota
	shutdownClear
	shutdownState
)

// openConfig holds host settings for one open instance. Slice fields belong to
// the device.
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

// persistentState groups device data retained across starts. Individual
// commands and startup rules can still change its contents.
type persistentState struct {
	allocation   pcrAllocation
	pcrPolicy    pcrPolicy
	hier         hierarchyState
	daConfig     daParameters
	persistent   map[tpm2.TPMHandle]*object
	seeds        hierarchySeeds
	proofs       hierarchyProofs
	ekCA         *CA
	ekRoot       *x509.Certificate
	eks          map[EKAlg]*ekInfo
	nv           nvStore // defined indices and the counter high-water mark
	da           daState
	commandAudit commandAuditState
	clockMS      uint64
	resetCount   uint32
	restartCnt   uint32
}

// startupState holds resources for the open device. An in-place platform
// Restart preserves reset-scoped state, including saved session reservations,
// but drops loaded slots.
type startupState struct {
	exclusiveAudit     uint64
	hier               hierarchyStartup
	contexts           contextState
	sessionMS          uint64 // monotonic session time across restarts and resumes
	policyOriginMS     uint64 // session time at the most recent Startup(CLEAR)
	nullSeed           []byte
	nullProof          [64]byte // keys NULL-hierarchy tickets until reset, never imaged
	objects            objectSlots
	sessions           sessionSlots
	pcr                pcrState
	commandAuditDigest []byte

	started bool
}

// lifecycleState tracks the current power cycle, pending shutdown and the
// frozen image after Close.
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

// derivedState holds rebuildable data excluded from state images.
type derivedState struct {
	commandList []uint32         // TPMA_CC entries sorted by command code for the frozen profile
	wrongEK     map[EKAlg][]byte // cached mismatched certificates for EK fixtures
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

// TPM is one simulated TPM. Its methods are safe for concurrent use. Close the
// device when all clients have finished.
type TPM struct {
	mu sync.Mutex

	profile deviceProfile // resolved device profile frozen for this open
	cfg     openConfig
	device  persistentState
	startup startupState
	life    lifecycleState
	derived derivedState
	tests   testState
	obs     observationState // per-open-instance observation; never imaged
	rw      rwState
}
