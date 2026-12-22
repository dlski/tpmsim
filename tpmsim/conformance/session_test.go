// Policy-session authorization tests. Every expected response code and state
// effect was observed against the Microsoft reference simulator
// (go-tpm-tools v0.4.11) with the same command sequence.
package conformance_test

import (
	"bytes"
	"fmt"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// rawPolicySession sends a precisely chosen request authorization area for a
// real policy session started out of band. go-tpm's policy session computes the
// HMAC itself, which would hide the wrong-HMAC and empty-auth cases.
type rawPolicySession struct {
	handle   tpm2.TPMHandle
	nonce    []byte
	attrs    tpm2.TPMASession
	auth     []byte
	nonceTPM tpm2.TPM2BNonce
}

func (s *rawPolicySession) Init(transport.TPM) error           { return nil }
func (s *rawPolicySession) CleanupFailure(transport.TPM) error { return nil }
func (s *rawPolicySession) NonceTPM() tpm2.TPM2BNonce          { return s.nonceTPM }
func (s *rawPolicySession) NewNonceCaller() error              { return nil }
func (s *rawPolicySession) IsEncryption() bool                 { return false }
func (s *rawPolicySession) IsDecryption() bool                 { return false }
func (s *rawPolicySession) Encrypt([]byte) error               { return nil }
func (s *rawPolicySession) Decrypt([]byte) error               { return nil }
func (s *rawPolicySession) Handle() tpm2.TPMHandle             { return s.handle }
func (s *rawPolicySession) Authorize(tpm2.TPMCC, []byte, []byte, []tpm2.TPM2BName, int) (*tpm2.TPMSAuthCommand, error) {
	return &tpm2.TPMSAuthCommand{
		Handle:        s.handle,
		Nonce:         tpm2.TPM2BNonce{Buffer: s.nonce},
		Attributes:    s.attrs,
		Authorization: tpm2.TPM2BData{Buffer: s.auth},
	}, nil
}
func (s *rawPolicySession) Validate(_ tpm2.TPMRC, _ tpm2.TPMCC, _ []byte, _ []tpm2.TPM2BName, _ int, auth *tpm2.TPMSAuthResponse) error {
	s.nonceTPM = auth.Nonce
	return nil
}

func newRawPolicySession(handle tpm2.TPMHandle, cont bool, auth []byte) *rawPolicySession {
	return &rawPolicySession{
		handle: handle,
		nonce:  bytes.Repeat([]byte{0x22}, 32),
		attrs:  tpm2.TPMASession{ContinueSession: cont},
		auth:   auth,
	}
}

// policyRawRC returns the numeric TPM_RC, keeping FMT1 index bits.
func policyRawRC(err error) uint32 {
	if err == nil {
		return 0
	}
	if rc, ok := err.(tpm2.TPMRC); ok {
		return uint32(rc)
	}
	return 0xffffffff
}

func wantPolicyRC(t *testing.T, what string, err error, want uint32) {
	t.Helper()
	if got := policyRawRC(err); got != want {
		t.Fatalf("%s: rc = 0x%03x, want 0x%03x (err %v)", what, got, want, err)
	}
}

// policySignTemplate is an unrestricted ECC signing key with the EK authPolicy.
func policySignTemplate(policy []byte, noDA bool) tpm2.TPMTPublic {
	p := signTemplate(tpm2.TPMAlgECC)
	p.ObjectAttributes.NoDA = noDA
	p.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}
	return p
}

func startPolicySession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return r.SessionHandle
}

func policyDigest(t *testing.T, tr transport.TPM, sess tpm2.TPMHandle) []byte {
	t.Helper()
	r, err := (tpm2.PolicyGetDigest{PolicySession: sess}).Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	return append([]byte(nil), r.PolicyDigest.Buffer...)
}

func policySecretEndorsement(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) {
	t.Helper()
	if _, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: ps}).Execute(tr); err != nil {
		t.Fatalf("PolicySecret(ENDORSEMENT): %v", err)
	}
}

func validPolicySession(t *testing.T, tr transport.TPM) tpm2.TPMHandle {
	t.Helper()
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	policySecretEndorsement(t, tr, ps)
	return ps
}

// policyActivation holds one AK/EK pair and its credential blob.
type policyActivation struct {
	tr       transport.TPM
	ak, ek   *tpm2.CreatePrimaryResponse
	id, sec  []byte
	secret   []byte
	ekPolicy []byte
}

func newPolicyActivation(t *testing.T, tr transport.TPM) *policyActivation {
	t.Helper()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
	ekPub, err := ek.OutPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("policy regression credential 32b")
	id, sec, err := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	return &policyActivation{tr: tr, ak: ak, ek: ek, id: id, sec: sec, secret: secret,
		ekPolicy: append([]byte(nil), tpm2.RSAEKTemplate.AuthPolicy.Buffer...)}
}

// activate runs TPM2_ActivateCredential with the AK on a password session
// (handle 1) and the policy session on the EK (handle 2, session index 2).
func (a *policyActivation) activate(cont bool, auth []byte, ps tpm2.TPMHandle) ([]byte, error) {
	r, err := (tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: a.ak.ObjectHandle, Name: a.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle:      tpm2.AuthHandle{Handle: a.ek.ObjectHandle, Name: a.ek.Name, Auth: newRawPolicySession(ps, cont, auth)},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: a.id},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: a.sec},
	}).Execute(a.tr)
	if err != nil {
		return nil, err
	}
	return r.CertInfo.Buffer, nil
}

// policySign sends TPM2_Sign with the given authorization on the key.
func policySign(tr transport.TPM, key *tpm2.CreatePrimaryResponse, auth tpm2.Session) error {
	_, err := (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: key.ObjectHandle, Name: key.Name, Auth: auth},
		Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr)
	return err
}

// TestPolicyAuthorization checks the policy-session authorization behaviour of
// TPM2_ActivateCredential and TPM2_Sign against the reference: the same
// supported command on each side, with response code, session index and state
// changes.
func TestPolicyAuthorization(t *testing.T) {
	t.Run("valid-empty-auth-succeeds-and-resets-policy", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-valid")))
		a := newPolicyActivation(t, s.Transport())
		ps := validPolicySession(t, s.Transport())
		if got := policyDigest(t, s.Transport(), ps); !bytes.Equal(got, a.ekPolicy) {
			t.Fatalf("policy digest %x, want the EK authPolicy %x", got, a.ekPolicy)
		}
		got, err := a.activate(true, nil, ps)
		if err != nil {
			t.Fatalf("valid policy session with empty request authorization: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		if !bytes.Equal(got, a.secret) {
			t.Fatalf("recovered %q, want %q", got, a.secret)
		}
		// The reference resets the policy digest after a successful use when
		// continueSession is set, so the session cannot authorize again.
		if d := policyDigest(t, s.Transport(), ps); !bytes.Equal(d, make([]byte, 32)) {
			t.Fatalf("policy digest after successful use = %x, want 32 zero bytes", d)
		}
		if _, err := a.activate(true, nil, ps); policyRawRC(err) != 0xA9D {
			t.Fatalf("reusing a spent policy session: rc=0x%03x, want 0x%03x", policyRawRC(err), 0xA9D)
		}
	})

	t.Run("policy-mismatch-is-policy-fail-session-2-no-da", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-mismatch")))
		a := newPolicyActivation(t, s.Transport())
		for i := 0; i < 3; i++ {
			ps := startPolicySession(t, s.Transport(), tpm2.TPMSEPolicy) // zero digest
			_, err := a.activate(true, nil, ps)
			wantPolicyRC(t, fmt.Sprintf("mismatch %d", i+1), err, 0xA9D) // POLICY_FAIL | session 2
			if d := policyDigest(t, s.Transport(), ps); !bytes.Equal(d, make([]byte, 32)) {
				t.Fatalf("mismatch %d changed the session digest to %x", i+1, d)
			}
			if _, err := (tpm2.FlushContext{FlushHandle: ps}).Execute(s.Transport()); err != nil {
				t.Fatalf("FlushContext: %v", err)
			}
		}
		// Three policy mismatches are not DA failures: a valid session still works.
		if _, err := a.activate(true, nil, validPolicySession(t, s.Transport())); err != nil {
			t.Fatalf("valid policy session after three mismatches: rc=0x%03x (%v)", policyRawRC(err), err)
		}
	})

	t.Run("policy-mismatch-preserves-digest", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-preserve")))
		a := newPolicyActivation(t, s.Transport())
		ps := startPolicySession(t, s.Transport(), tpm2.TPMSEPolicy)
		if _, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHOwner, PolicySession: ps}).Execute(s.Transport()); err != nil {
			t.Fatalf("PolicySecret(OWNER): %v", err)
		}
		before := policyDigest(t, s.Transport(), ps) // wrong digest, but well-defined
		_, err := a.activate(true, nil, ps)
		wantPolicyRC(t, "wrong digest", err, 0xA9D)
		if after := policyDigest(t, s.Transport(), ps); !bytes.Equal(after, before) {
			t.Fatalf("failed authorization changed the policy digest from %x to %x", before, after)
		}
	})

	t.Run("trial-session-is-attributes-session-2", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-trial")))
		a := newPolicyActivation(t, s.Transport())
		tr := startPolicySession(t, s.Transport(), tpm2.TPMSETrial)
		if _, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: tr}).Execute(s.Transport()); err != nil {
			t.Fatalf("PolicySecret(trial): %v", err)
		}
		if d := policyDigest(t, s.Transport(), tr); !bytes.Equal(d, a.ekPolicy) {
			t.Fatalf("trial digest %x, want %x", d, a.ekPolicy)
		}
		_, err := a.activate(true, nil, tr)
		wantPolicyRC(t, "trial session in authorization area", err, 0xA82) // ATTRIBUTES | session 2
		if d := policyDigest(t, s.Transport(), tr); !bytes.Equal(d, a.ekPolicy) {
			t.Fatalf("refused trial session changed the digest to %x", d)
		}
		if _, err := a.activate(true, nil, validPolicySession(t, s.Transport())); err != nil {
			t.Fatalf("valid policy session after trial refusal: rc=0x%03x (%v)", policyRawRC(err), err)
		}
	})

	t.Run("wrong-request-hmac-is-bad-auth-session-2-no-da", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-hmac")))
		a := newPolicyActivation(t, s.Transport())
		ps := validPolicySession(t, s.Transport())
		_, err := a.activate(true, bytes.Repeat([]byte{0xAA}, 32), ps)
		wantPolicyRC(t, "wrong request HMAC", err, 0xAA2) // BAD_AUTH | session 2
		if d := policyDigest(t, s.Transport(), ps); !bytes.Equal(d, a.ekPolicy) {
			t.Fatalf("refused request HMAC changed the policy digest to %x", d)
		}
		// The refusal is not a DA failure and the session is still usable.
		got, err := a.activate(true, nil, ps)
		if err != nil {
			t.Fatalf("retry with empty request auth: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		if !bytes.Equal(got, a.secret) {
			t.Fatalf("retry recovered %q, want %q", got, a.secret)
		}
	})

	t.Run("valid-policy-works-during-password-lockout", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-lockout")))
		tr := s.Transport()
		key, err := (tpm2.CreatePrimary{
			PrimaryHandle: tpm2.TPMRHOwner,
			InPublic:      tpm2.New2B(policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, false)),
		}).Execute(tr)
		if err != nil {
			t.Fatalf("CreatePrimary(DA key): %v", err)
		}
		sign := func(sess tpm2.Session) uint32 {
			return policyRawRC(policySign(tr, key, sess))
		}
		for i := 0; i < 3; i++ {
			if rc := sign(tpm2.PasswordAuth([]byte("wrong"))); rc != 0x98E {
				t.Fatalf("wrong password %d: rc=0x%03x, want TPM_RC_AUTH_FAIL | session 1", i+1, rc)
			}
		}
		// The entity is now DA locked out. A policy session without
		// PolicyAuthValue/PolicyPassword does not check DA, so the reference
		// still authorizes the valid policy.
		ps := validPolicySession(t, tr)
		if rc := sign(newRawPolicySession(ps, true, nil)); rc != 0 {
			t.Fatalf("valid policy session during lockout: rc=0x%03x, want success", rc)
		}
	})

	t.Run("continue-session-clear-flushes-session", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-flush")))
		a := newPolicyActivation(t, s.Transport())
		ps := validPolicySession(t, s.Transport())
		if _, err := a.activate(false, nil, ps); err != nil {
			t.Fatalf("activate with continueSession clear: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		_, err := (tpm2.PolicyGetDigest{PolicySession: ps}).Execute(s.Transport())
		wantPolicyRC(t, "PolicyGetDigest on flushed session handle", err, 0x910) // TPM_RC_REFERENCE_H0
	})

	t.Run("flushed-auth-session-is-reference-s0", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-flushed-auth")))
		tr := s.Transport()
		key := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, false))
		sess, closer, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 32)
		if err != nil {
			t.Fatalf("PolicySession: %v", err)
		}
		_ = closer
		if _, err := (tpm2.FlushContext{FlushHandle: sess.Handle()}).Execute(tr); err != nil {
			t.Fatalf("FlushContext: %v", err)
		}
		err = policySign(tr, key, sess)
		wantPolicyRC(t, "flushed policy session in authorization area", err, 0x918) // TPM_RC_REFERENCE_S0
	})

	t.Run("policy-fail-on-noda-and-empty-policy", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-empty")))
		tr := s.Transport()
		noDA := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, true))
		empty := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(nil, false))
		for name, key := range map[string]*tpm2.CreatePrimaryResponse{"NoDA key": noDA, "empty AuthPolicy": empty} {
			ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
			err := policySign(tr, key, newRawPolicySession(ps, true, nil))
			wantPolicyRC(t, name+" with a fresh policy session", err, 0x99D) // POLICY_FAIL | session 1
			if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
				t.Fatalf("%s: refusal changed the digest to %x", name, d)
			}
		}
	})

	t.Run("hierarchy-policy-is-auth-unavailable", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-hierarchy")))
		tr := s.Transport()
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		_, err := (tpm2.CreatePrimary{
			PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: newRawPolicySession(ps, true, nil)},
			InPublic:      tpm2.New2B(policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, true)),
		}).Execute(tr)
		wantPolicyRC(t, "policy session on the owner hierarchy", err, 0x12F) // TPM_RC_AUTH_UNAVAILABLE
	})

	t.Run("gotpm-policy-hmac-accepted", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-gotpm")))
		tr := s.Transport()
		key := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, false))
		sess := tpm2.Policy(tpm2.TPMAlgSHA256, 32, func(t transport.TPM, handle tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
			_, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, NonceTPM: nonce}).Execute(t)
			return err
		})
		if err := policySign(tr, key, sess); err != nil {
			t.Fatalf("Sign with a go-tpm policy session HMAC: rc=0x%03x (%v)", policyRawRC(err), err)
		}
	})
}

// TestPolicyResponseNonceRandFailure checks that a policy session whose fresh
// response nonce cannot be drawn answers TPM_RC_FAILURE instead of leaving the
// session with an empty nonce, and that the refusal does not spend the policy.
func TestPolicyResponseNonceRandFailure(t *testing.T) {
	r := &failingRand{left: 1 << 20}
	s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-nonce-rand")), tpmsim.WithRand(r))
	tr := s.Transport()
	// An RSA RSASSA key signs without drawing randomness, so exhausting the
	// source after session setup leaves only the response nonce to fail.
	tmpl := signTemplate(tpm2.TPMAlgRSA)
	tmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: append([]byte(nil), tpm2.RSAEKTemplate.AuthPolicy.Buffer...)}
	key := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	ps := validPolicySession(t, tr)
	r.left = 0
	err := policySign(tr, key, newRawPolicySession(ps, true, nil))
	wantPolicyRC(t, "policy response nonce with an exhausted random source", err, 0x101) // TPM_RC_FAILURE
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
		t.Fatalf("the refusal changed the policy digest to %x", d)
	}
}

// TestPolicyAuthorizedNV checks policy permissions independently of
// AUTHREAD and AUTHWRITE. A matching digest grants only the allowed direction.
func TestPolicyAuthorizedNV(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("p01-policy-nv")))
	tr := s.Transport()
	policy := append([]byte(nil), tpm2.RSAEKTemplate.AuthPolicy.Buffer...)
	define := func(idx tpm2.TPMHandle, attrs tpm2.TPMANV) tpm2.NamedHandle {
		pub := tpm2.TPMSNVPublic{
			NVIndex:    tpm2.TPMIRHNVIndex(idx),
			NameAlg:    tpm2.TPMAlgSHA256,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
			DataSize:   4,
			Attributes: attrs,
		}
		if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
			t.Fatalf("NVDefineSpace(%#x): %v", uint32(idx), err)
		}
		r, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
		if err != nil {
			t.Fatalf("NVReadPublic(%#x): %v", uint32(idx), err)
		}
		return tpm2.NamedHandle{Handle: idx, Name: r.NVName}
	}
	without := define(0x01500090, tpm2.TPMANV{AuthWrite: true, AuthRead: true})
	with := define(0x01500091, tpm2.TPMANV{PolicyWrite: true, PolicyRead: true})

	valid := func() *rawPolicySession {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		policySecretEndorsement(t, tr, ps)
		return newRawPolicySession(ps, true, nil)
	}
	flush := func(sess tpm2.Session) {
		if _, err := (tpm2.FlushContext{FlushHandle: sess.Handle()}).Execute(tr); err != nil {
			t.Fatalf("FlushContext: %v", err)
		}
	}

	// Without POLICYWRITE / POLICYREAD the policy is not available.
	sess := valid()
	_, err := (tpm2.NVWrite{
		AuthHandle: tpm2.AuthHandle{Handle: without.Handle, Name: without.Name, Auth: sess},
		NVIndex:    without,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte("x")},
	}).Execute(tr)
	wantPolicyRC(t, "NV_Write without POLICYWRITE", err, 0x12f) // TPM_RC_AUTH_UNAVAILABLE
	flush(sess)

	sess = valid()
	_, err = (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: without.Handle, Name: without.Name, Auth: sess},
		NVIndex:    without,
		Size:       4,
	}).Execute(tr)
	wantPolicyRC(t, "NV_Read without POLICYREAD", err, 0x12f) // TPM_RC_AUTH_UNAVAILABLE
	flush(sess)

	// With the attributes, a valid policy session writes and reads, and a
	// policy digest mismatch is POLICY_FAIL on session 1.
	sess = valid()
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.AuthHandle{Handle: with.Handle, Name: with.Name, Auth: sess},
		NVIndex:    with,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte("pol!")},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write with POLICYWRITE: rc=0x%03x (%v)", policyRawRC(err), err)
	}
	flush(sess)

	sess = valid()
	r, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: with.Handle, Name: with.Name, Auth: sess},
		NVIndex:    with,
		Size:       4,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read with POLICYREAD: rc=0x%03x (%v)", policyRawRC(err), err)
	}
	if string(r.Data.Buffer) != "pol!" {
		t.Fatalf("NV_Read returned %q, want %q", r.Data.Buffer, "pol!")
	}
	flush(sess)

	fresh := startPolicySession(t, tr, tpm2.TPMSEPolicy) // zero digest
	_, err = (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: with.Handle, Name: with.Name, Auth: newRawPolicySession(fresh, true, nil)},
		NVIndex:    with,
		Size:       4,
	}).Execute(tr)
	wantPolicyRC(t, "NV_Read with a mismatched policy digest", err, 0x99d) // POLICY_FAIL | session 1
	if _, err := (tpm2.FlushContext{FlushHandle: fresh}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(fresh): %v", err)
	}
}
