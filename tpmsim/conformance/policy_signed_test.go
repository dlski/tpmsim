package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func signedStartSession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) (tpm2.TPMHandle, []byte) {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x31}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return r.SessionHandle, append([]byte(nil), r.NonceTPM.Buffer...)
}

func signedAuthHashOf(nonceTPM, cpHashA, policyRef []byte, expiration int32) []byte {
	h := sha256.New()
	h.Write(nonceTPM)
	var exp [4]byte
	binary.BigEndian.PutUint32(exp[:], uint32(expiration))
	h.Write(exp[:])
	h.Write(cpHashA)
	h.Write(policyRef)
	return h.Sum(nil)
}

func signedPolicyDigestOf(state []byte, cc tpm2.TPMCC, authName, policyRef []byte) []byte {
	h := sha256.New()
	h.Write(state)
	var code [4]byte
	binary.BigEndian.PutUint32(code[:], uint32(cc))
	h.Write(code[:])
	h.Write(authName)
	first := h.Sum(nil)
	h = sha256.New()
	h.Write(first)
	h.Write(policyRef)
	return h.Sum(nil)
}

func signedB2(b []byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	return append(p, b...)
}

func signedPolicySignedParams(nonceTPM, cpHashA, policyRef []byte, expiration int32, auth []byte) []byte {
	p := signedB2(nonceTPM)
	p = append(p, signedB2(cpHashA)...)
	p = append(p, signedB2(policyRef)...)
	p = binary.BigEndian.AppendUint32(p, uint32(expiration))
	return append(p, auth...)
}

func signedTicketParams(timeout, cpHashA, policyRef, authName []byte, tag tpm2.TPMST, hier tpm2.TPMHandle, digest []byte) []byte {
	p := signedB2(timeout)
	p = append(p, signedB2(cpHashA)...)
	p = append(p, signedB2(policyRef)...)
	p = append(p, signedB2(authName)...)
	p = binary.BigEndian.AppendUint16(p, uint16(tag))
	p = binary.BigEndian.AppendUint32(p, uint32(hier))
	return append(p, signedB2(digest)...)
}

func signedRawCallRC(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, params []byte) uint32 {
	t.Helper()
	cmd := make([]byte, 10)
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	for _, h := range handles {
		cmd = binary.BigEndian.AppendUint32(cmd, uint32(h))
	}
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	out, err := tr.Send(cmd)
	if err != nil || len(out) < 10 {
		t.Fatalf("Send(0x%x): %v, %d bytes", uint32(cc), err, len(out))
	}
	return binary.BigEndian.Uint32(out[6:10])
}

func signedTicketRC(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle, timeout, cpHashA, policyRef, authName []byte, tag tpm2.TPMST, hier tpm2.TPMHandle, digest []byte) uint32 {
	t.Helper()
	params := signedTicketParams(timeout, cpHashA, policyRef, authName, tag, hier, digest)
	return signedRawCallRC(t, tr, tpm2.TPMCCPolicyTicket, []tpm2.TPMHandle{ps}, params)
}

func signedPolicySignedCall(t *testing.T, tr transport.TPM, key *tpm2.LoadExternalResponse, ps tpm2.TPMHandle, nonceTPM, cpHashA, policyRef []byte, expiration int32, sig tpm2.TPMTSignature) (*tpm2.PolicySignedResponse, error) {
	t.Helper()
	return (tpm2.PolicySigned{
		AuthObject:    tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		PolicySession: ps,
		NonceTPM:      tpm2.TPM2BNonce{Buffer: nonceTPM},
		CPHashA:       tpm2.TPM2BDigest{Buffer: cpHashA},
		PolicyRef:     tpm2.TPM2BNonce{Buffer: policyRef},
		Expiration:    expiration,
		Auth:          sig,
	}).Execute(tr)
}

func signedSetup(t *testing.T, opts ...tpmsim.Option) (*tpmsim.TPM, transport.TPM, *tpm2.LoadExternalResponse, crypto.Signer) {
	t.Helper()
	all := append([]tpmsim.Option{tpmsim.WithSeed([]byte("policy-signed-refusals"))}, opts...)
	s := openBasicPlatform(t, all...)
	priv := extGenECC(t)
	pub := extECCPublic(&priv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	key := extLoadPublic(t, s.Transport(), pub, tpm2.TPMRHOwner)
	return s, s.Transport(), key, priv
}

func signedHandleRC(code tpm2.TPMRC, index int) uint32 {
	return uint32(code) | (uint32(index) << 8)
}

func TestPolicySignedTrialAndNonNegativeExpiration(t *testing.T) {
	t.Run("trial-calculation", func(t *testing.T) {
		_, tr, key, priv := signedSetup(t)
		trial, nonce := signedStartSession(t, tr, tpm2.TPMSETrial)
		wrongNonce := append([]byte(nil), nonce...)
		wrongNonce[0] ^= 0xff
		policyRef := []byte("trial-policy-ref")
		wrongSig := extSign(t, priv, tpm2.TPMAlgECDSA, make([]byte, 32))
		resp, err := signedPolicySignedCall(t, tr, key, trial, wrongNonce, []byte{1, 2, 3}, policyRef, -3, wrongSig)
		if err != nil {
			t.Fatalf("trial PolicySigned: %v", err)
		}
		if len(resp.Timeout.Buffer) != 0 {
			t.Fatalf("trial timeout = %x, want empty", resp.Timeout.Buffer)
		}
		if resp.PolicyTicket.Tag != tpm2.TPMSTAuthSigned || resp.PolicyTicket.Hierarchy != tpm2.TPMRHNull || len(resp.PolicyTicket.Digest.Buffer) != 0 {
			t.Fatalf("trial ticket = %+v, want null AUTH_SIGNED ticket", resp.PolicyTicket)
		}
		want := signedPolicyDigestOf(make([]byte, 32), tpm2.TPMCCPolicySigned, key.Name.Buffer, policyRef)
		if got := policyDigest(t, tr, trial); !bytes.Equal(got, want) {
			t.Fatalf("trial digest = %x, want %x", got, want)
		}
	})

	for _, tc := range []struct {
		name       string
		expiration int32
		policyRef  []byte
	}{
		{"zero-expiration", 0, nil},
		{"positive-expiration", 5, []byte("positive-ref")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, tr, key, priv := signedSetup(t)
			ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
			sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, nil, tc.policyRef, tc.expiration))
			resp, err := signedPolicySignedCall(t, tr, key, ps, nonce, nil, tc.policyRef, tc.expiration, sig)
			if err != nil {
				t.Fatalf("PolicySigned(%d): %v", tc.expiration, err)
			}
			if len(resp.Timeout.Buffer) != 0 {
				t.Fatalf("timeout = %x, want empty", resp.Timeout.Buffer)
			}
			if resp.PolicyTicket.Tag != tpm2.TPMSTAuthSigned || resp.PolicyTicket.Hierarchy != tpm2.TPMRHNull || len(resp.PolicyTicket.Digest.Buffer) != 0 {
				t.Fatalf("ticket = %+v, want null AUTH_SIGNED ticket", resp.PolicyTicket)
			}
			want := signedPolicyDigestOf(make([]byte, 32), tpm2.TPMCCPolicySigned, key.Name.Buffer, tc.policyRef)
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, want) {
				t.Fatalf("digest = %x, want %x", got, want)
			}
		})
	}
}

func TestPolicySignedAuthSignedTicketRoundTripAndReset(t *testing.T) {
	t.Run("session-relative-ticket", func(t *testing.T) {
		now := time.Unix(1000, 0)
		_, tr, key, priv := signedSetup(t, tpmsim.WithClock(func() time.Time { return now }))
		ps1, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		cpHashA := bytes.Repeat([]byte{0x22}, 32)
		policyRef := []byte("bound-ref")
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, cpHashA, policyRef, -2))
		resp, err := signedPolicySignedCall(t, tr, key, ps1, nonce, cpHashA, policyRef, -2, sig)
		if err != nil {
			t.Fatalf("PolicySigned negative: %v", err)
		}
		if len(resp.Timeout.Buffer) != 8 || binary.BigEndian.Uint64(resp.Timeout.Buffer)&(uint64(1)<<63) != 0 {
			t.Fatalf("bound timeout = %x, want 8 bytes without reset flag", resp.Timeout.Buffer)
		}
		if resp.PolicyTicket.Tag != tpm2.TPMSTAuthSigned || resp.PolicyTicket.Hierarchy != tpm2.TPMRHOwner || len(resp.PolicyTicket.Digest.Buffer) != 64 {
			t.Fatalf("bound ticket = %+v", resp.PolicyTicket)
		}
		want := signedPolicyDigestOf(make([]byte, 32), tpm2.TPMCCPolicySigned, key.Name.Buffer, policyRef)
		if got := policyDigest(t, tr, ps1); !bytes.Equal(got, want) {
			t.Fatalf("PolicySigned digest = %x, want %x", got, want)
		}

		ps2, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		setOwnerEnabled(t, tr, false)
		if rc := signedTicketRC(t, tr, ps2, resp.Timeout.Buffer, cpHashA, policyRef, key.Name.Buffer, resp.PolicyTicket.Tag, resp.PolicyTicket.Hierarchy, resp.PolicyTicket.Digest.Buffer); rc != extParamRC(tpm2.TPMRCTicket, 5) {
			t.Fatalf("disabled issuer: got %#x", rc)
		}
		setOwnerEnabled(t, tr, true)
		if rc := signedTicketRC(t, tr, ps2, resp.Timeout.Buffer, cpHashA, policyRef, key.Name.Buffer,
			resp.PolicyTicket.Tag, resp.PolicyTicket.Hierarchy, resp.PolicyTicket.Digest.Buffer); rc != 0 {
			t.Fatalf("PolicyTicket roundtrip rc=0x%03x", rc)
		}
		if got := policyDigest(t, tr, ps2); !bytes.Equal(got, want) {
			t.Fatalf("PolicyTicket digest = %x, want %x", got, want)
		}

		now = now.Add(2001 * time.Millisecond)
		ps3, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		if rc := signedTicketRC(t, tr, ps3, resp.Timeout.Buffer, cpHashA, policyRef, key.Name.Buffer,
			resp.PolicyTicket.Tag, resp.PolicyTicket.Hierarchy, resp.PolicyTicket.Digest.Buffer); rc != extParamRC(tpm2.TPMRCExpired, 1) {
			t.Fatalf("expired PolicyTicket rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCExpired, 1))
		}
		if got := policyDigest(t, tr, ps3); !bytes.Equal(got, make([]byte, 32)) {
			t.Fatalf("expired PolicyTicket changed digest to %x", got)
		}
	})

	t.Run("expires-on-reset", func(t *testing.T) {
		s, tr, key, priv := signedSetup(t, tpmsim.WithClock(func() time.Time { return time.Unix(1000, 0) }))
		ps1, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		policyRef := []byte("reset-ref")
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nil, nil, policyRef, -2))
		resp, err := signedPolicySignedCall(t, tr, key, ps1, nil, nil, policyRef, -2, sig)
		if err != nil {
			t.Fatalf("PolicySigned reset ticket: %v", err)
		}
		if len(resp.Timeout.Buffer) != 8 || binary.BigEndian.Uint64(resp.Timeout.Buffer)&(uint64(1)<<63) == 0 {
			t.Fatalf("reset timeout = %x, want reset flag set", resp.Timeout.Buffer)
		}
		if resp.PolicyTicket.Tag != tpm2.TPMSTAuthSigned || resp.PolicyTicket.Hierarchy != tpm2.TPMRHOwner || len(resp.PolicyTicket.Digest.Buffer) != 64 {
			t.Fatalf("reset ticket = %+v", resp.PolicyTicket)
		}
		authName := append([]byte(nil), key.Name.Buffer...)
		want := signedPolicyDigestOf(make([]byte, 32), tpm2.TPMCCPolicySigned, authName, policyRef)

		ps2, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		if rc := signedTicketRC(t, tr, ps2, resp.Timeout.Buffer, nil, policyRef, authName,
			resp.PolicyTicket.Tag, resp.PolicyTicket.Hierarchy, resp.PolicyTicket.Digest.Buffer); rc != 0 {
			t.Fatalf("PolicyTicket before reset rc=0x%03x", rc)
		}
		if got := policyDigest(t, tr, ps2); !bytes.Equal(got, want) {
			t.Fatalf("digest before reset = %x, want %x", got, want)
		}

		if err := s.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		ps3, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		if rc := signedTicketRC(t, tr, ps3, resp.Timeout.Buffer, nil, policyRef, authName,
			resp.PolicyTicket.Tag, resp.PolicyTicket.Hierarchy, resp.PolicyTicket.Digest.Buffer); rc != extParamRC(tpm2.TPMRCTicket, 5) {
			t.Fatalf("PolicyTicket after reset rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCTicket, 5))
		}
		if got := policyDigest(t, tr, ps3); !bytes.Equal(got, make([]byte, 32)) {
			t.Fatalf("reset-refused PolicyTicket changed digest to %x", got)
		}
	})
}

func TestPolicySignedRefusals(t *testing.T) {
	zero := make([]byte, 32)

	t.Run("nonce-mismatch", func(t *testing.T) {
		_, tr, key, priv := signedSetup(t)
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		wrong := append([]byte(nil), nonce...)
		wrong[0] ^= 0xff
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(wrong, nil, nil, 0))
		_, err := signedPolicySignedCall(t, tr, key, ps, wrong, nil, nil, 0, sig)
		extRequireParam(t, err, tpm2.TPMRCNonce, 1)
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
			t.Fatalf("nonce refusal changed digest to %x", got)
		}
	})

	t.Run("expired", func(t *testing.T) {
		now := time.Unix(1000, 0)
		_, tr, key, priv := signedSetup(t, tpmsim.WithClock(func() time.Time { return now }))
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		now = now.Add(1001 * time.Millisecond)
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, nil, nil, 1))
		_, err := signedPolicySignedCall(t, tr, key, ps, nonce, nil, nil, 1, sig)
		extRequireParam(t, err, tpm2.TPMRCExpired, 4)
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
			t.Fatalf("expired refusal changed digest to %x", got)
		}
	})

	t.Run("cpHash-size-and-union-conflict", func(t *testing.T) {
		_, tr, key, priv := signedSetup(t)
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		short := make([]byte, 31)
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, short, nil, 0))
		_, err := signedPolicySignedCall(t, tr, key, ps, nonce, short, nil, 0, sig)
		extRequireParam(t, err, tpm2.TPMRCSize, 2)
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
			t.Fatalf("short cpHash refusal changed digest to %x", got)
		}

		cp1 := bytes.Repeat([]byte{0x41}, 32)
		cp2 := bytes.Repeat([]byte{0x42}, 32)
		sig1 := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, cp1, nil, 0))
		if _, err := signedPolicySignedCall(t, tr, key, ps, nonce, cp1, nil, 0, sig1); err != nil {
			t.Fatalf("first cpHash PolicySigned: %v", err)
		}
		after := policyDigest(t, tr, ps)
		sig2 := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, cp2, nil, 0))
		_, err = signedPolicySignedCall(t, tr, key, ps, nonce, cp2, nil, 0, sig2)
		wantPolicyRC(t, "conflicting PolicySigned cpHash", err, uint32(tpm2.TPMRCCPHash))
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, after) {
			t.Fatalf("cpHash conflict changed digest to %x", got)
		}

		ps2, nonce2 := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		nh := bytes.Repeat([]byte{0x55}, 32)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps2, assertPolicyB2(nh)); rc != 0 {
			t.Fatalf("PolicyNameHash setup rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps2)
		sig3 := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce2, cp1, nil, 0))
		_, err = signedPolicySignedCall(t, tr, key, ps2, nonce2, cp1, nil, 0, sig3)
		wantPolicyRC(t, "PolicySigned with union occupied", err, uint32(tpm2.TPMRCCPHash))
		if got := policyDigest(t, tr, ps2); !bytes.Equal(got, before) {
			t.Fatalf("union refusal changed digest to %x", got)
		}
	})

	t.Run("signature-refusals", func(t *testing.T) {
		_, tr, key, priv := signedSetup(t)
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		wrongSig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, nil, nil, 1))
		_, err := signedPolicySignedCall(t, tr, key, ps, nonce, nil, nil, 0, wrongSig)
		extRequireParam(t, err, tpm2.TPMRCSignature, 5)
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
			t.Fatalf("bad signature changed digest to %x", got)
		}

		params := signedPolicySignedParams(nonce, nil, nil, 0, []byte{0, 0})
		if rc := signedRawCallRC(t, tr, tpm2.TPMCCPolicySigned, []tpm2.TPMHandle{key.ObjectHandle, ps}, params); rc != extParamRC(tpm2.TPMRCScheme, 5) {
			t.Fatalf("NULL signature rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCScheme, 5))
		}

		rsaPriv := extGenRSA(t)
		rsaPub := extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgRSASSA, extSignAttrs())
		rsaKey := extLoadPublic(t, tr, rsaPub, tpm2.TPMRHOwner)
		psRSA, nonceRSA := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		ecSig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonceRSA, nil, nil, 0))
		_, err = signedPolicySignedCall(t, tr, rsaKey, psRSA, nonceRSA, nil, nil, 0, ecSig)
		extRequireParam(t, err, tpm2.TPMRCScheme, 5)
		if got := policyDigest(t, tr, psRSA); !bytes.Equal(got, zero) {
			t.Fatalf("scheme refusal changed digest to %x", got)
		}
	})

	t.Run("malformed-and-trailing", func(t *testing.T) {
		_, tr, key, _ := signedSetup(t)
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		over := bytes.Repeat([]byte{0x77}, 65)

		check := func(name string, params []byte, want uint32) {
			t.Helper()
			if rc := signedRawCallRC(t, tr, tpm2.TPMCCPolicySigned, []tpm2.TPMHandle{key.ObjectHandle, ps}, params); rc != want {
				t.Fatalf("%s rc=0x%03x, want 0x%03x", name, rc, want)
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
				t.Fatalf("%s changed digest to %x", name, got)
			}
		}

		check("oversized nonce", signedPolicySignedParams(over, nil, nil, 0, []byte{0, 0}), extParamRC(tpm2.TPMRCSize, 1))
		p := signedB2(nil)
		p = append(p, signedB2(over)...)
		check("oversized cpHash", p, extParamRC(tpm2.TPMRCSize, 2))
		p = append(signedB2(nil), signedB2(nil)...)
		p = append(p, signedB2(over)...)
		check("oversized policyRef", p, extParamRC(tpm2.TPMRCSize, 3))
		check("truncated", signedB2(nonce), uint32(tpm2.TPMRCCommandSize))

		trial, _ := signedStartSession(t, tr, tpm2.TPMSETrial)
		trailing := append(signedPolicySignedParams(nil, nil, nil, 0, []byte{0, byte(tpm2.TPMAlgNull)}), 0x99)
		if rc := signedRawCallRC(t, tr, tpm2.TPMCCPolicySigned, []tpm2.TPMHandle{key.ObjectHandle, trial}, trailing); rc != uint32(tpm2.TPMRCSize) {
			t.Fatalf("trailing PolicySigned rc=0x%03x, want 0x%03x", rc, uint32(tpm2.TPMRCSize))
		}
		if got := policyDigest(t, tr, trial); !bytes.Equal(got, zero) {
			t.Fatalf("trailing PolicySigned changed digest to %x", got)
		}
	})
}

func TestPolicyTicketRefusals(t *testing.T) {
	type madeTicket struct {
		timeout, cpHashA, policyRef, authName []byte
		tag                                   tpm2.TPMST
		hier                                  tpm2.TPMHandle
		digest                                []byte
	}
	makeTicket := func(t *testing.T, tr transport.TPM, key *tpm2.LoadExternalResponse, priv crypto.Signer, cpHashA, policyRef []byte) madeTicket {
		t.Helper()
		ps, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		sig := extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nonce, cpHashA, policyRef, -2))
		resp, err := signedPolicySignedCall(t, tr, key, ps, nonce, cpHashA, policyRef, -2, sig)
		if err != nil {
			t.Fatalf("PolicySigned ticket setup: %v", err)
		}
		return madeTicket{
			timeout:   append([]byte(nil), resp.Timeout.Buffer...),
			cpHashA:   append([]byte(nil), cpHashA...),
			policyRef: append([]byte(nil), policyRef...),
			authName:  append([]byte(nil), key.Name.Buffer...),
			tag:       resp.PolicyTicket.Tag,
			hier:      resp.PolicyTicket.Hierarchy,
			digest:    append([]byte(nil), resp.PolicyTicket.Digest.Buffer...),
		}
	}

	t.Run("trial-refused-and-malformed", func(t *testing.T) {
		_, tr, key, priv := signedSetup(t, tpmsim.WithClock(func() time.Time { return time.Unix(1000, 0) }))
		tk := makeTicket(t, tr, key, priv, nil, []byte("ticket-ref"))

		trial, _ := signedStartSession(t, tr, tpm2.TPMSETrial)
		if rc := signedTicketRC(t, tr, trial, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, tk.digest); rc != signedHandleRC(tpm2.TPMRCAttributes, 1) {
			t.Fatalf("trial PolicyTicket rc=0x%03x, want 0x%03x", rc, signedHandleRC(tpm2.TPMRCAttributes, 1))
		}
		if got := policyDigest(t, tr, trial); !bytes.Equal(got, make([]byte, 32)) {
			t.Fatalf("trial PolicyTicket changed digest to %x", got)
		}

		ps, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		checks := []struct {
			name string
			rc   uint32
			want uint32
		}{
			{"short timeout", signedTicketRC(t, tr, ps, tk.timeout[:7], tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, tk.digest), extParamRC(tpm2.TPMRCSize, 1)},
			{"bad tag", signedTicketRC(t, tr, ps, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tpm2.TPMSTHashCheck, tk.hier, tk.digest), extParamRC(tpm2.TPMRCTag, 5)},
			{"bad hierarchy", signedTicketRC(t, tr, ps, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tpm2.TPMHandle(0x12345678), tk.digest), extParamRC(tpm2.TPMRCValue, 5)},
			{"bad digest", signedTicketRC(t, tr, ps, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, bytes.Repeat([]byte{0xaa}, 64)), extParamRC(tpm2.TPMRCTicket, 5)},
			{"short cpHash", signedTicketRC(t, tr, ps, tk.timeout, make([]byte, 31), tk.policyRef, tk.authName, tk.tag, tk.hier, tk.digest), extParamRC(tpm2.TPMRCSize, 2)},
		}
		for _, tc := range checks {
			if tc.rc != tc.want {
				t.Fatalf("%s rc=0x%03x, want 0x%03x", tc.name, tc.rc, tc.want)
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, make([]byte, 32)) {
				t.Fatalf("%s changed digest to %x", tc.name, got)
			}
		}

		tampered := append([]byte(nil), tk.digest...)
		tampered[0] ^= 0xff
		if rc := signedTicketRC(t, tr, ps, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, tampered); rc != extParamRC(tpm2.TPMRCTicket, 5) {
			t.Fatalf("tampered ticket rc=0x%03x, want ticket error", rc)
		}
	})

	t.Run("conflict-and-expired", func(t *testing.T) {
		now := time.Unix(1000, 0)
		_, tr, key, priv := signedSetup(t, tpmsim.WithClock(func() time.Time { return now }))
		cp1 := bytes.Repeat([]byte{0x44}, 32)
		cp2 := bytes.Repeat([]byte{0x33}, 32)
		tk := makeTicket(t, tr, key, priv, cp1, []byte("conflict-ref"))

		ps, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		if _, err := (tpm2.PolicyCPHash{
			PolicySession: ps,
			CPHashA:       tpm2.TPM2BDigest{Buffer: cp2},
		}).Execute(tr); err != nil {
			t.Fatalf("PolicyCPHash setup: %v", err)
		}
		before := policyDigest(t, tr, ps)
		if rc := signedTicketRC(t, tr, ps, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, tk.digest); rc != uint32(tpm2.TPMRCCPHash) {
			t.Fatalf("conflicting PolicyTicket rc=0x%03x, want 0x%03x", rc, uint32(tpm2.TPMRCCPHash))
		}
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, before) {
			t.Fatalf("conflict changed digest to %x", got)
		}

		ps2, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		now = now.Add(2001 * time.Millisecond)
		if rc := signedTicketRC(t, tr, ps2, tk.timeout, tk.cpHashA, tk.policyRef, tk.authName, tk.tag, tk.hier, tk.digest); rc != extParamRC(tpm2.TPMRCExpired, 1) {
			t.Fatalf("expired PolicyTicket rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCExpired, 1))
		}
		if got := policyDigest(t, tr, ps2); !bytes.Equal(got, make([]byte, 32)) {
			t.Fatalf("expired PolicyTicket changed digest to %x", got)
		}
	})
}
