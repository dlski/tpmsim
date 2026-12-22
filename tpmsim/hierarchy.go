package tpmsim

import (
	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// hierarchyState is the persistent authority state of the three non-platform
// persistent hierarchies. The zero value is valid: empty auth values and
// policies, with TPM_Clear enabled. Platform credentials and policies are
// reset-scoped and live in hierarchyStartup instead.
type hierarchyState struct {
	OwnerAuth            []byte
	OwnerPolicy          []byte
	OwnerPolicyAlg       tpm2.TPMAlgID
	EndorsementAuth      []byte
	EndorsementPolicy    []byte
	EndorsementPolicyAlg tpm2.TPMAlgID
	LockoutAuth          []byte
	LockoutPolicy        []byte
	LockoutPolicyAlg     tpm2.TPMAlgID
	DisableClear         bool
}

// hierarchyStartup holds the state-clear hierarchy switches and platform
// authority. Its zero value is the post-startup default: all hierarchies
// enabled and empty platform auth/policy. Every start replaces it with the
// zero value before installing the new startup state.
type hierarchyStartup struct {
	DisableOwner       bool
	DisableEndorsement bool
	DisablePlatform    bool
	DisablePlatformNV  bool
	PlatformAuth       []byte
	PlatformPolicy     []byte
	PlatformPolicyAlg  tpm2.TPMAlgID
}

// hierarchyPolicyValid checks that a policy matches its declared hash
// algorithm. TPM_ALG_NULL (or the unset zero value) is accepted only as an
// empty policy.
func hierarchyPolicyValid(alg tpm2.TPMAlgID, policy []byte) bool {
	if len(policy) == 0 {
		return alg == 0 || alg == tpm2.TPMAlgNull
	}
	if alg == 0 || alg == tpm2.TPMAlgNull {
		return false
	}
	size := tpmalg.DigestSize(alg)
	return size != 0 && len(policy) == size
}

// configured decides whether the image needs authority state.
func (h hierarchyState) configured() bool {
	return h.DisableClear || len(h.OwnerAuth)+len(h.EndorsementAuth)+len(h.LockoutAuth) > 0 ||
		len(h.OwnerPolicy)+len(h.EndorsementPolicy)+len(h.LockoutPolicy) > 0 ||
		h.OwnerPolicyAlg != 0 || h.EndorsementPolicyAlg != 0 || h.LockoutPolicyAlg != 0
}

// valid reports whether a persistent hierarchy state could have been produced
// by the TPM and can be restored from an image.
func (h hierarchyState) valid() bool {
	auths := [][]byte{h.OwnerAuth, h.EndorsementAuth, h.LockoutAuth}
	for _, auth := range auths {
		if len(auth) > maxDigestSize {
			return false
		}
	}
	policies := []struct {
		alg    tpm2.TPMAlgID
		policy []byte
	}{
		{h.OwnerPolicyAlg, h.OwnerPolicy},
		{h.EndorsementPolicyAlg, h.EndorsementPolicy},
		{h.LockoutPolicyAlg, h.LockoutPolicy},
	}
	for _, p := range policies {
		if !hierarchyPolicyValid(p.alg, p.policy) {
			return false
		}
	}
	return true
}

// clearDisabled reports whether TPM2_Clear is currently disabled by
// TPM2_ClearControl.
func (h *hierarchyState) clearDisabled() bool { return h.DisableClear }

// setClearDisabled applies a validated TPM2_ClearControl value.
func (h *hierarchyState) setClearDisabled(disabled bool) { h.DisableClear = disabled }

// setAuth replaces one persistent hierarchy authValue. The caller validates
// the handle and supplies an already normalized, owned value.
func (h *hierarchyState) setAuth(handle tpm2.TPMHandle, auth []byte) {
	switch handle {
	case tpm2.TPMRHOwner:
		h.OwnerAuth = auth
	case tpm2.TPMRHEndorsement:
		h.EndorsementAuth = auth
	case tpm2.TPMRHLockout:
		h.LockoutAuth = auth
	}
}

// setPolicy replaces one persistent hierarchy policy. The caller validates
// the digest/hash pair and supplies an owned digest.
func (h *hierarchyState) setPolicy(handle tpm2.TPMHandle, policy []byte, alg tpm2.TPMAlgID) {
	switch handle {
	case tpm2.TPMRHOwner:
		h.OwnerPolicy, h.OwnerPolicyAlg = policy, alg
	case tpm2.TPMRHEndorsement:
		h.EndorsementPolicy, h.EndorsementPolicyAlg = policy, alg
	case tpm2.TPMRHLockout:
		h.LockoutPolicy, h.LockoutPolicyAlg = policy, alg
	}
}

// enabled reports whether a hierarchy handle is currently usable in the
// reset-scoped startup state. Unknown handles report false.
func (h *hierarchyStartup) enabled(handle tpm2.TPMHandle) bool {
	switch handle {
	case tpm2.TPMRHOwner:
		return !h.DisableOwner
	case tpm2.TPMRHEndorsement:
		return !h.DisableEndorsement
	case tpm2.TPMRHPlatform:
		return !h.DisablePlatform
	case tpm2.TPMRHPlatformNV:
		return !h.DisablePlatformNV
	case tpm2.TPMRHNull, tpm2.TPMRHLockout:
		return true
	}
	return false
}

// setEnabled updates the reset-scoped switch for enable.
func (h *hierarchyStartup) setEnabled(enable tpm2.TPMHandle, on bool) {
	disabled := !on
	switch enable {
	case tpm2.TPMRHOwner:
		h.DisableOwner = disabled
	case tpm2.TPMRHEndorsement:
		h.DisableEndorsement = disabled
	case tpm2.TPMRHPlatform:
		h.DisablePlatform = disabled
	case tpm2.TPMRHPlatformNV:
		h.DisablePlatformNV = disabled
	}
}

// setPlatformAuth replaces the reset-scoped platform authValue with an
// already normalized, owned value.
func (h *hierarchyStartup) setPlatformAuth(auth []byte) { h.PlatformAuth = auth }

// setPlatformPolicy replaces the reset-scoped platform policy.
func (h *hierarchyStartup) setPlatformPolicy(policy []byte, alg tpm2.TPMAlgID) {
	h.PlatformPolicy, h.PlatformPolicyAlg = policy, alg
}

// hierarchyEntity resolves a permanent hierarchy handle to its authorization
// state. Disabled hierarchies are hidden so authorization cannot use their
// credentials until a permitted command or a startup re-enables them.
func (s *TPM) hierarchyEntity(h tpm2.TPMHandle) (*entity, bool) {
	makeEntity := func(auth, policy []byte) *entity {
		return &entity{
			auth:            auth,
			policy:          policy,
			policyAvailable: len(policy) != 0,
			name:            handleName(h),
		}
	}
	switch h {
	case tpm2.TPMRHOwner:
		if !s.startup.hier.enabled(h) {
			return nil, false
		}
		return makeEntity(s.device.hier.OwnerAuth, s.device.hier.OwnerPolicy), true
	case tpm2.TPMRHEndorsement:
		if !s.startup.hier.enabled(h) {
			return nil, false
		}
		return makeEntity(s.device.hier.EndorsementAuth, s.device.hier.EndorsementPolicy), true
	case tpm2.TPMRHLockout:
		e := makeEntity(s.device.hier.LockoutAuth, s.device.hier.LockoutPolicy)
		e.recovery = s.profile.platform
		return e, true
	case tpm2.TPMRHPlatform:
		if !s.startup.hier.enabled(h) {
			return nil, false
		}
		return makeEntity(s.startup.hier.PlatformAuth, s.startup.hier.PlatformPolicy), true
	case tpm2.TPMRHPlatformNV:
		if !s.startup.hier.enabled(h) {
			return nil, false
		}
		return &entity{name: handleName(h)}, true
	case tpm2.TPMRHNull:
		return &entity{name: handleName(h)}, true
	}
	return nil, false
}

// hierarchyAuthHandle reports whether h may authorize a hierarchy credential
// or policy command.
func hierarchyAuthHandle(h tpm2.TPMHandle) bool {
	switch h {
	case tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform, tpm2.TPMRHLockout:
		return true
	}
	return false
}

// cmdHierarchyChangeAuth implements TPM2_HierarchyChangeAuth (Part 3 §24.8).
func cmdHierarchyChangeAuth(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// Validate the hierarchy handle, then decode and size-check the new auth
	// value before changing any credential.
	h := c.handles[0]
	if !hierarchyAuthHandle(h) {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	auth, err := wire.ReadAuthValue(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if h == tpm2.TPMRHPlatform {
		s.startup.hier.setPlatformAuth(auth)
	} else {
		s.device.hier.setAuth(h, auth)
	}
	c.sessions[0].responseAuthValue = auth
	return nil, nil, nil
}

// cmdSetPrimaryPolicy implements TPM2_SetPrimaryPolicy (Part 3 §24.3).
func cmdSetPrimaryPolicy(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// Validate the handle and parse the complete policy/hash pair before
	// checking the digest size against the algorithm.
	h := c.handles[0]
	if !hierarchyAuthHandle(h) {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	policy := append([]byte(nil), c.p.TPM2B()...)
	alg := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if len(policy) > maxDigestSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if alg != 0 && alg != tpm2.TPMAlgNull {
		if _, ok := tpmalg.LookupHash(alg); !ok {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
		}
	}
	if !hierarchyPolicyValid(alg, policy) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}

	// Only owner, endorsement, and lockout policies persist; the platform
	// policy belongs to the reset-scoped startup state.
	if h == tpm2.TPMRHPlatform {
		s.startup.hier.setPlatformPolicy(policy, alg)
	} else {
		s.device.hier.setPolicy(h, policy, alg)
	}
	return nil, nil, nil
}

// hierarchyFlushObjects drops loaded objects belonging to a hierarchy that is
// being disabled, matching ObjectFlushHierarchy in the reference.
func (s *TPM) hierarchyFlushObjects(h tpm2.TPMHandle) {
	for obj := range s.startup.objects.removeWhere(func(o *object) bool { return o.Hierarchy == h }) {
		s.obs.traceFlushedObject(obj)
	}
}

// cmdHierarchyControl implements TPM2_HierarchyControl (Part 3 §24.2).
func cmdHierarchyControl(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// Validate the handle and both parameters before enforcing the
	// authorization rules, so malformed values never change a switch.
	auth := c.handles[0]
	switch auth {
	case tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform:
	default:
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	enable := tpm2.TPMHandle(c.p.U32())
	stateByte := c.p.U8()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	switch enable {
	case tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV:
	default:
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if stateByte > 1 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	enableNow := stateByte == 1

	// Platform switches require platform authorization. Owner and endorsement
	// may disable themselves with their own authority, but only platform may
	// re-enable a disabled hierarchy.
	switch enable {
	case tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV:
		if auth != tpm2.TPMRHPlatform {
			return nil, nil, wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: platform authorization is required")
		}
	case tpm2.TPMRHOwner, tpm2.TPMRHEndorsement:
		if auth != tpm2.TPMRHPlatform && auth != enable {
			return nil, nil, wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: authorization cannot change this hierarchy")
		}
		if !s.startup.hier.enabled(enable) && enableNow && auth != tpm2.TPMRHPlatform {
			return nil, nil, wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: only platform authorization can enable a disabled hierarchy")
		}
	}

	// A no-op state change succeeds without flushing objects. Disabling a
	// hierarchy flushes its loaded objects; saved contexts and persistent
	// objects remain stored and are gated when they are used.
	if s.startup.hier.enabled(enable) == enableNow {
		return nil, nil, nil
	}
	s.startup.hier.setEnabled(enable, enableNow)
	if !enableNow && enable != tpm2.TPMRHPlatformNV {
		s.hierarchyFlushObjects(enable)
	}
	return nil, nil, nil
}

// cmdClearControl implements TPM2_ClearControl (Part 3 §24.7).
func cmdClearControl(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// Only lockout and platform may control TPM2_Clear. Validate the YES/NO
	// parameter before applying the lockout-only restriction.
	auth := c.handles[0]
	if auth != tpm2.TPMRHLockout && auth != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	disable := c.p.U8()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if disable > 1 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}

	// Lockout may disable Clear but may not re-enable it. Platform can do
	// either direction.
	if auth == tpm2.TPMRHLockout && disable == 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCAuthFail, "tpmsim: lockout authorization cannot enable clear")
	}
	s.device.hier.setClearDisabled(disable == 1)
	return nil, nil, nil
}
