package tpmsim

import (
	"bytes"
	"crypto/hmac"
	"io"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

const (
	decryptParam uint8 = 0x20 // caller encrypted the request
	encryptParam uint8 = 0x40 // caller requests an encrypted response
)

// Resolve the direction and session slots before authentication. An extra
// session may protect parameters, but cannot take another entity's place.
func (s *TPM) checkSessionLayout(c *cmdCtx) error {
	allowed := c.spec.protection
	for i, a := range c.sessions {
		// A password has no nonce, even when the profile does not support parameter protection.
		if a.handle == tpm2.TPMRSPW && len(a.nonce) != 0 {
			return wire.SessionError(tpm2.TPMRCNonce, i+1)
		}
		if !s.profile.platform {
			continue
		}
		dirs := a.attrs & (decryptParam | encryptParam)
		if i >= len(c.spec.auth) && dirs == 0 && a.attrs&auditAttr == 0 {
			return wire.SessionError(tpm2.TPMRCAttributes, i+1)
		}
		if a.handle == tpm2.TPMRSPW {
			if a.attrs&^1 != 0 {
				return wire.SessionError(tpm2.TPMRCAttributes, i+1)
			}
			continue
		}
		ps := s.startup.sessions.lookup(a.handle)
		if ps == nil {
			return wire.ReferenceSessionError(i)
		}
		for _, prior := range c.sessions[:i] {
			if prior.handle == a.handle {
				return wire.SessionError(tpm2.TPMRCHandle, i+1)
			}
		}
		// Only HMAC sessions may audit. Reset and exclusive flags require audit.
		if a.attrs&(auditResetAttr|auditExclusiveAttr) != 0 && a.attrs&auditAttr == 0 || a.attrs&auditAttr != 0 && ps.Type != tpm2.TPMSEHMAC {
			return wire.SessionError(tpm2.TPMRCAttributes, i+1)
		}
		if a.attrs&^(1|decryptParam|encryptParam|auditResetAttr|auditExclusiveAttr|auditAttr) != 0 || dirs&^allowed != 0 || (dirs != 0 && ps.AESBits == 0) {
			return wire.SessionError(tpm2.TPMRCAttributes, i+1)
		}
		if i >= len(c.spec.auth) && ps.Type != tpm2.TPMSEHMAC {
			return wire.SessionError(tpm2.TPMRCType, i+1)
		}
		allowed &^= dirs
	}
	return nil
}

// The authorizing session binds the other protection sessions' TPM nonces.
// A session used for both directions contributes once.
func extraNonces(sessions []authSession, loaded *sessionSlots) []byte {
	var decrypt, encrypt []byte
	for _, a := range sessions[1:] {
		if a.attrs&encryptParam != 0 {
			encrypt = loaded.lookup(a.handle).NonceTPM
		} else if a.attrs&decryptParam != 0 {
			decrypt = loaded.lookup(a.handle).NonceTPM
		}
	}
	return concat(decrypt, encrypt)
}

// verifyRequest authenticates the transmitted parameters. Decide whether to
// include authValue here, while the original Name and binding are available.
// The first NV write changes the Name. A credential change also changes the
// value used in the response, without revisiting that binding decision.
func (s *TPM) verifyRequest(c *cmdCtx, idx int, ent *entity) error {
	a := &c.sessions[idx]
	ps := s.startup.sessions.lookup(a.handle)
	cpHash, ok := s.commandCPHash(c, ps.Hash)
	if !ok {
		return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	if len(ps.CPHash) > 0 && !bytes.Equal(ps.CPHash, cpHash) {
		return wire.SessionError(tpm2.TPMRCPolicyFail, idx+1)
	}
	// PolicyParameters omits the Names but still covers parameters as sent,
	// before the first parameter is decrypted.
	if want := ps.Assertions.ParameterHash; len(want) != 0 {
		got := tpmalg.Digest(ps.Hash, concat(policyCC(c.cc), c.params))
		if !bytes.Equal(got, want) {
			return wire.SessionError(tpm2.TPMRCPolicyFail, idx+1)
		}
	}
	var auth []byte
	if ent != nil {
		auth = bytes.TrimRight(ent.auth, "\x00")
	}
	value := concat(ps.SessionKey, auth)
	key := ps.SessionKey
	// Only policies requiring a credential participate in ordinary lockout.
	// Keep direct-role eligibility separate from this check.
	if ent != nil && (ps.Assertions.Password || ps.Assertions.AuthValue) {
		if err := s.device.da.checkLockout(ent); err != nil {
			return err
		}
	}
	if ps.Assertions.Password && ent != nil {
		if !passwordMatches(a.auth, ent.auth) {
			return s.authFailure(ent, idx+1)
		}
		a.value = value
		return nil
	}
	includeAuth := ps.Assertions.AuthValue && ent != nil
	if ps.Type == tpm2.TPMSEHMAC && ent != nil {
		bound := len(ps.BindName) > 0 && bytes.Equal(ent.name, ps.BindName) && hmac.Equal(ent.auth, ps.BindAuth)
		includeAuth = !bound
	}
	if includeAuth {
		key = value
	}
	// Without PolicyAuthValue the ordinary policy session may send an
	// empty authorization only when it has no session key.
	if len(a.auth) != 0 || len(key) != 0 || ps.Type == tpm2.TPMSEHMAC {
		h, _ := tpmalg.CryptoHash(ps.Hash)
		mac := hmac.New(h.New, key)
		mac.Write(cpHash)
		mac.Write(a.nonce)
		mac.Write(ps.NonceTPM)
		if idx == 0 && s.profile.platform {
			mac.Write(extraNonces(c.sessions, &s.startup.sessions))
		}
		mac.Write([]byte{a.attrs})
		if !hmac.Equal(mac.Sum(nil), a.auth) {
			if ent != nil && (ps.Type == tpm2.TPMSEHMAC || ps.Assertions.AuthValue) {
				return s.authFailure(ent, idx+1)
			}
			return wire.SessionError(tpm2.TPMRCBadAuth, idx+1)
		}
	}
	a.includeAuth = includeAuth
	a.responseAuthValue = auth
	a.value = value
	return nil
}

func (s *TPM) decryptRequest(c *cmdCtx) error {
	if !s.profile.platform {
		return nil
	}
	for _, a := range c.sessions {
		if a.attrs&decryptParam == 0 {
			continue
		}
		ps := s.startup.sessions.lookup(a.handle)
		plain, err := tpmalg.CryptFirstParameter(ps.Hash, ps.AESBits, a.value, a.nonce, ps.NonceTPM, c.params, false)
		if err != nil {
			return wire.ParamError(tpm2.TPMRCSize, 1)
		}
		c.p = wire.NewReader(plain)
	}
	return nil
}

// Encrypt before computing any response HMAC. All sessions must see the
// same wire bytes and the encrypting session must use exactly this nonce.
func (s *TPM) encryptResponse(c *cmdCtx, params []byte) ([]byte, error) {
	if !s.profile.platform {
		return params, nil
	}
	for i := range c.sessions {
		a := &c.sessions[i]
		if a.attrs&encryptParam == 0 {
			continue
		}
		ps := s.startup.sessions.lookup(a.handle)
		nonce := a.responseNonce
		return tpmalg.CryptFirstParameter(ps.Hash, ps.AESBits, a.value, nonce, a.nonce, params, true)
	}
	return params, nil
}

// Keep the next nonce on the command until the action has succeeded.
func (s *TPM) prepareResponseNonces(c *cmdCtx) error {
	for i := range c.sessions {
		a := &c.sessions[i]
		if a.handle == tpm2.TPMRSPW {
			continue
		}
		nonce, err := s.nextSessionNonce(s.startup.sessions.lookup(a.handle))
		if err != nil {
			return err
		}
		a.responseNonce = nonce
	}
	return nil
}

func (s *TPM) nextSessionNonce(ps *session) ([]byte, error) {
	n := make([]byte, len(ps.NonceTPM))
	if _, err := io.ReadFull(s.cfg.rand, n); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: reading randomness: %v", err)
	}
	return n, nil
}
