package tpmsim

import (
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Options configures Open. A zero value selects the default for that field.
type Options struct {
	TraceTiming bool             // measure host dispatch timing when the builder enables tracing
	Clock       func() time.Time // default time.Now; drives TPMS_CLOCK_INFO.clock, DA timers and certificate validity
	Rand        io.Reader        // default crypto/rand.Reader; serials, nonces, the null seed; never keys
	Seed        []byte           // nil: hierarchy seeds and generated keys from crypto/rand; set: derived deterministically for tests
	State       []byte           // non-nil: resume this image instead of manufacturing
	StatePath   string           // non-empty: load from and save to this file; an existing file wins over State
	EKCA        *CA              // issuer of EK certificates; nil = a generated ECDSA P-256 root
	EKAlgs      []EKAlg          // EKs to certify at manufacture; nil = {EKRSA2048, EKECCP256}
	Vendor      Vendor           // zero fields take the defaults listed in Vendor
	MaxObjects  int              // loaded transient objects before TPM_RC_OBJECT_MEMORY; 0 = 3
	MaxSessions int              // loaded sessions before TPM_RC_SESSION_MEMORY; 0 = 3
}

// Option sets one Options field.
type Option func(*Options)

// WithTraceTiming adds monotonic host offsets and durations to Builder.Trace
// records. It does not enable tracing, change the TPM clock or add delays.
// Without it a trace records order and TPM clock values only.
func WithTraceTiming() Option { return func(o *Options) { o.TraceTiming = true } }

// WithClock supplies host time. The function can run under the device
// lock and must not call back into the same TPM.
func WithClock(c func() time.Time) Option { return func(o *Options) { o.Clock = c } }

// WithRand supplies entropy. Read can run under the device lock and must
// not call back into the same TPM.
func WithRand(r io.Reader) Option { return func(o *Options) { o.Rand = r } }

// WithSeed sets Options.Seed.
func WithSeed(seed []byte) Option { return func(o *Options) { o.Seed = seed } }

// WithState sets Options.State.
func WithState(image []byte) Option { return func(o *Options) { o.State = image } }

// WithStatePath sets Options.StatePath.
func WithStatePath(path string) Option { return func(o *Options) { o.StatePath = path } }

// WithEKCA sets Options.EKCA.
func WithEKCA(ca *CA) Option { return func(o *Options) { o.EKCA = ca } }

// WithEKAlgs sets Options.EKAlgs.
func WithEKAlgs(algs []EKAlg) Option { return func(o *Options) { o.EKAlgs = algs } }

// WithVendor sets Options.Vendor.
func WithVendor(v Vendor) Option { return func(o *Options) { o.Vendor = v } }

// WithMaxObjects sets Options.MaxObjects.
func WithMaxObjects(n int) Option { return func(o *Options) { o.MaxObjects = n } }

// WithMaxSessions sets Options.MaxSessions.
func WithMaxSessions(n int) Option { return func(o *Options) { o.MaxSessions = n } }

// EKAlg names an EK Credential Profile low-range template.
type EKAlg int

const (
	EKRSA2048 EKAlg = iota // template L-1, NV index 0x01C00002
	EKECCP256              // template L-2, NV index 0x01C0000A
)

// String returns a compact name for alg.
func (a EKAlg) String() string {
	switch a {
	case EKRSA2048:
		return "rsa2048"
	case EKECCP256:
		return "eccp256"
	}
	return "unknown"
}

// nvIndex returns the standard EK certificate NV index for alg.
func (a EKAlg) nvIndex() tpm2.TPMHandle {
	switch a {
	case EKRSA2048:
		return 0x01C00002
	case EKECCP256:
		return 0x01C0000A
	}
	return 0
}

// CA issues EK certificates: Cert and Key are the issuing CA; Chain holds the
// certificates above Cert, nearest first, root last; empty when Cert is the
// root.
//
// A CA supplied through Options.EKCA is used as given and is not copied: the
// caller keeps ownership of Cert, Key and Chain, must not modify them while the
// TPM is open, and must keep the signer usable for as long as the TPM is.
// EKCA() returns a CA whose Chain slice is a copy, so writing to the returned
// Chain cannot reach the TPM; the returned Cert and Key are the same values and
// must be treated as read-only.
type CA struct {
	Cert  *x509.Certificate
	Key   crypto.Signer
	Chain []*x509.Certificate
}

// Vendor sets the vendor properties; defaults: Manufacturer "SIMU", Model "tpmsim", FirmwareVersion 0x0001000000000000, SpecRevision 159.
type Vendor struct {
	Manufacturer    string // exactly 4 ASCII bytes: TPM_PT_MANUFACTURER
	Model           string // TPM_PT_VENDOR_STRING_1..4, at most 16 bytes
	FirmwareVersion uint64 // high 32 bits: TPM_PT_FIRMWARE_VERSION_1; low: _2
	SpecRevision    uint32 // TPM_PT_REVISION, e.g. 159 for 1.59
}

// Request describes one command to a Fault's Match.
type Request struct {
	Command tpm2.TPMCC       // command code
	Handles []tpm2.TPMHandle // handle area, in order
	NVIndex tpm2.TPMHandle   // the NV index an NV command names, 0 otherwise
	Seq     uint64           // 1 for the first command after Open
}

// Fault is one injected misbehaviour.
type Fault struct {
	Kind string
	// Match runs synchronously under the device lock with a private copy
	// of the request. Keep it bounded. Calling the same TPM, including
	// Snapshot, Capture or a fault removal function, will deadlock.
	Match func(Request) bool
	Times int
	Delay time.Duration
}

// Event is one recorded fault firing.
type Event struct {
	At     time.Time
	Kind   string
	Detail map[string]string
}

const (
	FaultLockout         = "lockout"          // TPM_RC_LOCKOUT 0x921
	FaultRetry           = "retry"            // TPM_RC_RETRY 0x922
	FaultNVUnavailable   = "nv_unavailable"   // TPM_RC_NV_UNAVAILABLE 0x923
	FaultNVRate          = "nv_rate"          // TPM_RC_NV_RATE 0x920
	FaultWrongEKCert     = "wrong_ek_cert"    //
	FaultClockRollback   = "clock_rollback"   //
	FaultClockJump       = "clock_jump"       //
	FaultUnexpectedReset = "unexpected_reset" //
	FaultSlow            = "slow"             //
	FaultObjectMemory    = "object_memory"    // TPM_RC_OBJECT_MEMORY 0x902
)

var (
	// ErrState reports a state image that is corrupt, foreign or of an unknown version.
	ErrState = errors.New("tpmsim: state image is corrupt, foreign or of an unknown version")
	// ErrClosed reports use of a closed TPM.
	ErrClosed = errors.New("tpmsim: TPM is closed")
	// ErrResponsePending reports a write while a response is unread.
	ErrResponsePending = errors.New("tpmsim: write while a response is unread")
	// ErrNoResponse reports a read with no response pending.
	ErrNoResponse = errors.New("tpmsim: read with no response pending")
	// ErrCredential reports an unsupported EK template or secret for MakeCredential.
	ErrCredential = errors.New("tpmsim: unsupported EK template or secret for MakeCredential")
)

// EKPublic returns the EK for alg, or nil when alg is not in EKAlgs. The key
// is a copy: writing to it does not change the TPM.
func (s *TPM) EKPublic(alg EKAlg) crypto.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ek := s.device.eks[alg]; ek != nil {
		return clonePublic(ek.Public)
	}
	return nil
}

// EKCertificate returns the DER written to alg's NV index, or nil when alg is not in EKAlgs.
func (s *TPM) EKCertificate(alg EKAlg) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ek := s.device.eks[alg]; ek != nil {
		return append([]byte(nil), ek.Cert...)
	}
	return nil
}

// EKCA returns the issuer of the EK certificates. The Chain slice is a copy;
// Cert and Key are the live values and must be treated as read-only.
func (s *TPM) EKCA() *CA {
	s.mu.Lock()
	defer s.mu.Unlock()
	ca := *s.device.ekCA
	ca.Chain = append([]*x509.Certificate(nil), s.device.ekCA.Chain...)
	return &ca
}

// Events returns a copy of the event log.
func (s *TPM) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Event, len(s.tests.events))
	for i, e := range s.tests.events {
		d := make(map[string]string, len(e.Detail))
		for k, v := range e.Detail {
			d[k] = v
		}
		out[i] = Event{At: e.At, Kind: e.Kind, Detail: d}
	}
	return out
}

// Transport returns the go-tpm transport; its Close closes s.
func (s *TPM) Transport() transport.TPMCloser { return &tpmTransport{s: s} }

// RW takes one whole command per Write and returns its response on the following Reads.
func (s *TPM) RW() io.ReadWriteCloser { return &rwConn{s: s} }
