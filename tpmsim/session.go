package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	"crypto/hmac"
	"encoding/binary"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// entity is the authorization state of one named entity.
type entity struct {
	recovery        bool
	auth            []byte
	policy          []byte
	policyAvailable bool
	da              bool
	name            []byte
}

// hierarchyProof returns the ticket-signing secret of a hierarchy handle.
func (s *TPM) hierarchyProof(h tpm2.TPMHandle) []byte {
	switch h {
	case tpm2.TPMRHEndorsement:
		return s.device.proofs.Endorsement
	case tpm2.TPMRHOwner:
		return s.device.proofs.Owner
	case tpm2.TPMRHPlatform:
		return s.device.proofs.Platform
	}
	return nil
}

// handleName returns the 4-byte name of a permanent handle.
func handleName(h tpm2.TPMHandle) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(h))
	return b
}

// entity resolves a handle to its authorization state.
func (s *TPM) entity(h tpm2.TPMHandle) (*entity, bool) {
	switch h {
	case tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform,
		tpm2.TPMRHPlatformNV, tpm2.TPMRHLockout, tpm2.TPMRHNull:
		return s.hierarchyEntity(h)
	}
	if h>>24 == 0x00 && h < pcrCount {
		return &entity{name: handleName(h)}, true
	}
	switch h >> 24 {
	case 0x80, 0x81:
		if o := s.lookupObject(h); o != nil {
			if o.sequence != nil {
				return &entity{auth: o.Auth}, true
			}
			return &entity{
				auth:            o.Auth,
				policy:          o.Public.AuthPolicy.Buffer,
				policyAvailable: true,
				da:              !o.Public.ObjectAttributes.NoDA,
				name:            o.Name,
			}, true
		}
	case 0x01:
		if n := s.device.nv.lookup(h); n != nil {
			return &entity{
				auth:            n.Auth,
				policy:          n.Public.AuthPolicy.Buffer,
				policyAvailable: len(n.Public.AuthPolicy.Buffer) != 0,
				da:              !n.Public.Attributes.NoDA,
				name:            nvName(n),
			}, true
		}
	}
	return nil, false
}

// addSession stores an authorization session. Session handles are context
// array indices, and the lowest free index is reused, as the reference's
// ContextIdSessionCreate does.
func (s *TPM) addSession(typ tpm2.TPMSE, hash tpm2.TPMAlgID, nonceTPM []byte) (*session, error) {
	if s.startup.sessions.count() >= s.cfg.maxSessions {
		return nil, wire.Errorf(tpm2.TPMRCSessionMemory, "tpmsim: no session slots")
	}
	handle, ok := s.startup.sessions.allocate(typ, s.startup.contexts.saved)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCSessionHandles, "tpmsim: no policy session handles")
	}
	digest := make([]byte, tpmalg.DigestSize(hash))
	sess := &session{startedMS: s.startup.sessionMS, Handle: handle, Type: typ, Hash: hash, Digest: digest, NonceTPM: nonceTPM, Lifetime: s.obs.assignLifetime()}
	s.startup.sessions.install(sess.Handle, sess)
	s.obs.traceAllocatedSession(sess)
	return sess, nil
}

// resetPolicy discards all assertion state together without changing the
// session handle, nonce, hash or original start time.
func (ps *session) resetPolicy() {
	ps.Digest = make([]byte, tpmalg.DigestSize(ps.Hash))
	ps.Assertions = policyAssertions{}
	ps.CPHash = nil
	ps.Command = 0
	ps.PCRCounter = 0
	ps.deadlineMS = 0
}

// responseHMAC computes the TPMS_AUTH_RESPONSE HMAC of a policy or HMAC
// session, as go-tpm's client validates it.
func (sess *session) responseHMAC(cc tpm2.TPMCC, params, nonceNew, nonceOld []byte, attrs uint8, macKey []byte) []byte {
	h, ok := tpmalg.CryptoHash(sess.Hash)
	if !ok {
		return nil
	}
	rp := h.New()
	rp.Write([]byte{0, 0, 0, 0}) // TPM_RC_SUCCESS
	rp.Write([]byte{byte(cc >> 24), byte(cc >> 16), byte(cc >> 8), byte(cc)})
	rp.Write(params)
	mac := hmac.New(h.New, macKey)
	mac.Write(rp.Sum(nil))
	mac.Write(nonceNew)
	mac.Write(nonceOld)
	mac.Write([]byte{attrs})
	return mac.Sum(nil)
}

// policySecretDigest applies TPM2_PolicySecret to a policy digest, using the
// session's own hash algorithm:
//
//	state = H(state ‖ TPM_CC_PolicySecret ‖ authName)
//	state = H(state ‖ policyRef)
func policySecretDigest(alg tpm2.TPMAlgID, state, authName, policyRef []byte) []byte {
	cc := make([]byte, 4)
	binary.BigEndian.PutUint32(cc, uint32(tpm2.TPMCCPolicySecret))
	s1 := tpmalg.Digest(alg, concat(state, cc, authName))
	return tpmalg.Digest(alg, concat(s1, policyRef))
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
