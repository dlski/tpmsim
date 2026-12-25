package tpmsim

import "fmt"

// Profile describes one simulated device's operational behaviour. The zero
// value selects the enrollment defaults. Profiles are immutable values: With methods
// return a changed copy.
type Profile struct {
	platform               bool
	pcrAuthMask            uint32
	nvBufferMax            int
	nvBufferMaxExplicit    bool
	nvReadOffsetRangeError bool

	families         keyFamilies
	digestCommands   bool
	policyExtensions bool
}

// DefaultProfile returns the enrollment defaults: a 1024-byte NV transfer limit.
func DefaultProfile() Profile {
	return Profile{nvBufferMax: maxNVBuffer}
}

// WithPlatformCommands adds random bytes, clock reading, algorithm parameter
// checks, self-tests, policy sealing, persistent objects, saved contexts,
// HMAC and protected sessions, command audit, NV counters, bits, extension,
// locks and certification. In this profile ReadPublic and signed attestations
// use parent-qualified names. The default enrollment profile
// keeps its original signer encoding and its 24 commands.
func (p Profile) WithPlatformCommands() Profile {
	p.platform = true
	return p
}

// WithPCRAuthGroup enables the platform commands and selects one shared
// authorization and policy group. The default group covers PCRs 20–22.
// Use PCR 23 for a resettable register at locality zero. Open rejects an
// empty group or an index outside 0–23. Reopen a saved policy with the same group.
func (p Profile) WithPCRAuthGroup(indices ...int) Profile {
	p.platform = true
	p.pcrAuthMask = 0
	for _, index := range indices {
		if index < 0 || index >= pcrCount {
			p.pcrAuthMask = 0
			break
		}
		p.pcrAuthMask |= 1 << index
	}
	if p.pcrAuthMask == 0 {
		p.pcrAuthMask = 1 << pcrCount // invalid explicit group
	}
	return p
}

// WithNVBufferMax returns a copy of p with TPM_PT_NV_BUFFER_MAX and the NV
// read and write transfer limit set to n. Values from 1 through 1024
// are accepted; an invalid explicit value is reported by Open.
func (p Profile) WithNVBufferMax(n int) Profile {
	p.nvBufferMax = n
	p.nvBufferMaxExplicit = true
	return p
}

// WithNVReadOffsetRangeError returns a copy of p that reports
// TPM_RC_NV_RANGE instead of TPM_RC_VALUE with parameter 2 when NV_Read names
// an initialized ordinary index and its offset is strictly beyond the index
// size. Earlier failures, writes, span errors and nonordinary indexes are
// unchanged.
func (p Profile) WithNVReadOffsetRangeError() Profile {
	p.nvReadOffsetRangeError = true
	return p
}

// Builder combines one device profile with existing host options. A builder
// belongs to its caller; each Open freezes the current profile and options into
// an independent TPM.
type Builder struct {
	profile     Profile
	opts        []Option
	inspect     bool
	traceSet    bool
	traceBuffer int

	// Apply at Open so a later Profile call preserves the opt-in.
	families         keyFamilies
	digestCommands   bool
	policyExtensions bool
}

// NewBuilder returns a builder configured with the enrollment defaults.
func NewBuilder() *Builder {
	return &Builder{profile: DefaultProfile()}
}

// Profile selects the device profile for subsequent Opens.
func (b *Builder) Profile(p Profile) *Builder {
	b.profile = p
	return b
}

// With appends host options applied once each, in caller order, on each Open.
func (b *Builder) With(opts ...Option) *Builder {
	b.opts = append(b.opts, opts...)
	return b
}

// WithMLKEM enables the platform commands and the optional ML-KEM-768
// commands and keys. The default EK set gains an H-27 certificate.
// Reopen its images with the same option. Explicit EK selections win.
func (b *Builder) WithMLKEM() *Builder {
	b.families.mlkem = true
	return b
}

// WithMLDSA enables platform commands and restricted ML-DSA-65 attestation
// keys. Combine it with WithMLKEM to provision an H-27 endorsement key.
func (b *Builder) WithMLDSA() *Builder {
	b.families.mldsa = true
	return b
}

// WithDigestCommands enables platform commands and the v185 SignDigest and
// VerifyDigestSignature pair for fixed-scheme RSA and ECDSA keys. It does
// not enable external Mu or change the device's key families.
func (b *Builder) WithDigestCommands() *Builder {
	b.digestCommands = true
	return b
}

// WithPolicyExtensions enables platform commands and the v185
// PolicyCapability and PolicyParameters assertions.
func (b *Builder) WithPolicyExtensions() *Builder {
	b.policyExtensions = true
	return b
}

// Inspect enables read-only snapshots for subsequent Opens. Observation is
// off by default; a TPM opened without it returns inspect.ErrDisabled from
// Snapshot.
func (b *Builder) Inspect() *Builder {
	b.inspect = true
	return b
}

// Trace enables snapshots and a bounded ring of the last n command and
// lifecycle records for subsequent Opens. Tracing is off by default; n must
// be positive. Repeated Opens get independent rings.
func (b *Builder) Trace(n int) *Builder {
	b.traceSet = true
	b.traceBuffer = n
	return b
}

// Open constructs a new TPM from the builder's current profile and options.
func (b *Builder) Open() (*TPM, error) {
	profile := b.profile
	profile.families = b.families
	profile.digestCommands = b.digestCommands
	profile.policyExtensions = b.policyExtensions
	opts := append([]Option(nil), b.opts...)
	traceCap := 0
	observe := b.inspect
	if b.traceSet {
		if b.traceBuffer <= 0 {
			return nil, fmt.Errorf("tpmsim: trace capacity must be positive, got %d", b.traceBuffer)
		}
		traceCap = b.traceBuffer
		observe = true
	}
	return openWithProfile(profile, observe, traceCap, opts...)
}
