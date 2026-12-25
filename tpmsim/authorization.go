package tpmsim

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// validateHandleArea reports missing in-range slots before authorization.
// FlushContext takes a parameter instead and may release a saved session.
func (s *TPM) validateHandleArea(c *cmdCtx) error {
	for i, h := range c.handles {
		if s.profile.platform {
			if err := s.checkResource(c, i, h); err != nil {
				return err
			}
		}
		switch h >> 24 {
		case 0x80:
			if s.startup.objects.lookup(h) == nil && objectSlotInRange(h, s.cfg.maxObjects) {
				return wire.ReferenceError(i + 1)
			}
		case 0x81:
			if s.profile.platform && s.device.persistent[h] == nil {
				return wire.HandleError(tpm2.TPMRCHandle, i+1)
			}
		case 0x02, 0x03:
			if c.spec.sessionHandle != i+1 {
				continue
			}
			if s.startup.sessions.lookup(h) == nil && s.startup.sessions.inRange(h) {
				return wire.ReferenceError(i + 1)
			}
		}
	}
	return nil
}

func (s *TPM) authorizesDA(spec command, handles []tpm2.TPMHandle, sessions []authSession) bool {
	for i, idx := range spec.auth {
		if i >= len(sessions) {
			break
		}
		if idx >= len(handles) {
			continue
		}
		if ent, ok := s.entity(handles[idx]); ok && ent.da {
			return true
		}
	}
	return false
}

// Authorization can update dictionary-attack accounting even when it refuses a
// command before the action runs.
func (s *TPM) authorize(c *cmdCtx) error {
	if len(c.sessions) < len(c.spec.auth) {
		return wire.Errorf(tpm2.TPMRCAuthMissing, "tpmsim: missing authorization")
	}
	for i := range c.sessions {
		a := c.sessions[i]
		if i >= len(c.spec.auth) {
			// Additional protection sessions carry no authorization for an entity.
			if err := s.verifyRequest(c, i, nil); err != nil {
				return err
			}
			continue
		}
		h := c.handles[c.spec.auth[i]]
		ent, ok := s.entity(h)
		if !ok {
			return wire.HandleError(tpm2.TPMRCHandle, i+1)
		}
		if ent.recovery && s.device.da.RecoveryDisabled {
			return wire.Errorf(tpm2.TPMRCLockout, "tpmsim: lockout authorization disabled")
		}
		switch a.handle {
		case tpm2.TPMRSPW:
			if err := s.checkAuthValue(c, i, h, ent); err != nil {
				return err
			}
			if !passwordMatches(a.auth, ent.auth) {
				return s.authFailure(ent, i+1)
			}
		case tpm2.TPMRHNull:
			return wire.SessionError(tpm2.TPMRCAuthType, i+1)
		default:
			ps := s.startup.sessions.lookup(a.handle)
			if ps == nil {
				return wire.ReferenceSessionError(i)
			}
			if ps.Type == tpm2.TPMSEHMAC {
				if err := s.checkAuthValue(c, i, h, ent); err != nil {
					return err
				}
				if err := s.verifyRequest(c, i, ent); err != nil {
					return err
				}
				continue
			}
			if ps.Type == tpm2.TPMSETrial {
				// A trial session cannot authorize, audit or encrypt.
				return wire.SessionError(tpm2.TPMRCAttributes, i+1)
			}
			if ps.Type != tpm2.TPMSEPolicy {
				return wire.SessionError(tpm2.TPMRCAuthType, i+1)
			}
			if !s.policyAvailable(c.cc, h, ent) {
				return wire.Errorf(tpm2.TPMRCAuthUnavailable, "tpmsim: %s: no policy is available for this entity", commandName(c.cc))
			}
			if ps.PCRCounter != 0 && ps.PCRCounter != s.startup.pcr.generation() {
				return wire.Errorf(tpm2.TPMRCPCRChanged, "tpmsim: PCRs changed after policy evaluation")
			}
			if !hmac.Equal(ps.Digest, ent.policy) {
				// A policy digest mismatch never counts as a DA failure.
				return wire.SessionError(tpm2.TPMRCPolicyFail, i+1)
			}
			if ps.deadlineMS != 0 && s.startup.sessionMS > ps.deadlineMS {
				return wire.SessionError(tpm2.TPMRCExpired, i+1)
			}
			if ps.Command == 0 && c.requiresCommandPolicy(i) {
				return wire.SessionError(tpm2.TPMRCPolicyFail, i+1)
			}
			if ps.Command != 0 && ps.Command != c.cc {
				return wire.SessionError(tpm2.TPMRCPolicyCC, i+1)
			}
			if err := s.checkAssertions(c, ps, h, i+1); err != nil {
				return err
			}
			if err := s.verifyRequest(c, i, ent); err != nil {
				return err
			}
			c.sessions[i].policyAuthorized = true
		}
	}
	return nil
}

// Duplication and special NV deletion require a policy restricted to this
// command. The platform authorization in the second NV slot is independent.
func (c *cmdCtx) requiresCommandPolicy(i int) bool {
	return c.spec.role(i) == roleDUP || (c.cc == tpm2.TPMCCNVUndefineSpaceSpecial && i == 0)
}

// passwordMatches compares plaintext passwords only. Padding is insignificant
// on either side because earlier images can contain an untrimmed authValue.
// Never apply this to an HMAC, digest or the transmitted command bytes.
func passwordMatches(supplied, stored []byte) bool {
	return hmac.Equal(bytes.TrimRight(supplied, "\x00"), bytes.TrimRight(stored, "\x00"))
}

// authFailure records one failed authorization and maps the entity role to the
// exact session refusal. Authorization selects whether the credential uses
// recovery, ordinary DA protection, or neither.
func (s *TPM) authFailure(ent *entity, session int) error {
	limits := s.device.daConfig.limits()
	switch {
	case ent.recovery:
		s.device.da.failRecovery(limits)
		return wire.SessionError(tpm2.TPMRCAuthFail, session)
	case !ent.da:
		return wire.SessionError(tpm2.TPMRCBadAuth, session)
	default:
		s.device.da.failProtected(limits, s.profile.platform)
		return wire.SessionError(tpm2.TPMRCAuthFail, session)
	}
}

// checkAuthValue applies the same role and lockout rules to passwords and
// HMACs. Part 3 assigns the role to an authorization position in the registry.
func (s *TPM) checkAuthValue(c *cmdCtx, i int, h tpm2.TPMHandle, ent *entity) error {
	if c.requiresCommandPolicy(i) {
		return wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: policy required for protected role")
	}
	if h < pcrCount && ent.policyAvailable {
		return wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: this PCR group requires a policy session")
	}
	if c.cc == tpm2.TPMCCNVChangeAuth {
		return wire.Errorf(tpm2.TPMRCAuthType, "tpmsim: NV_ChangeAuth requires a policy")
	}
	if obj := s.lookupObject(h); obj != nil && obj.sequence == nil {
		attrs := obj.Public.ObjectAttributes
		admin := c.spec.role(i) == roleADMIN
		if (admin && attrs.AdminWithPolicy) || (!admin && !attrs.UserWithAuth) {
			return wire.Errorf(tpm2.TPMRCAuthUnavailable, "tpmsim: role requires policy")
		}
	}
	return s.device.da.checkLockout(ent)
}

// checkLockout refuses a DA-protected entity's credential while ordinary
// dictionary-attack lockout is active. Policy-only authorization does not use
// a credential and does not call this check.
func (da *daState) checkLockout(ent *entity) error {
	if ent.da && da.InLockout {
		return wire.Errorf(tpm2.TPMRCLockout, "tpmsim: entity in lockout")
	}
	return nil
}

// policyAvailable reports whether a policy session may authorize entity h for
// command cc. An NV index with an authPolicy allows policy authorization only
// when the permission for that direction is set. Locking uses the same direction.
func (s *TPM) policyAvailable(cc tpm2.TPMCC, h tpm2.TPMHandle, ent *entity) bool {
	if !ent.policyAvailable {
		return false
	}
	if h>>24 != 0x01 {
		return true
	}
	n := s.device.nv.lookup(h)
	if n == nil {
		return false
	}
	switch cc {
	case tpm2.TPMCCNVChangeAuth, tpm2.TPMCCNVUndefineSpaceSpecial:
		return true
	case tpm2.TPMCCNVWrite, tpm2.TPMCCNVIncrement, tpm2.TPMCCNVSetBits, tpm2.TPMCCNVExtend, tpm2.TPMCCNVWriteLock:
		return n.Public.Attributes.PolicyWrite
	}
	return n.Public.Attributes.PolicyRead
}

// commandCPHash computes H_alg(CC || name of every handle || parameters).
func (s *TPM) commandCPHash(c *cmdCtx, alg tpm2.TPMAlgID) ([]byte, bool) {
	h, ok := tpmalg.CryptoHash(alg)
	if !ok {
		return nil, false
	}
	cp := h.New()
	var cc [4]byte
	binary.BigEndian.PutUint32(cc[:], uint32(c.cc))
	cp.Write(cc[:])
	for _, handle := range c.handles {
		cp.Write(s.cpHandleName(handle))
	}
	cp.Write(c.params)
	return cp.Sum(nil), true
}

// cpHandleName returns the name a cpHash carries for a handle: the entity's
// name when it has one, and the 4-byte handle otherwise (session handles).
func (s *TPM) cpHandleName(h tpm2.TPMHandle) []byte {
	if ent, ok := s.entity(h); ok {
		return ent.name
	}
	return handleName(h)
}
