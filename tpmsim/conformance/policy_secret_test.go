package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// startPolicySecretSession starts a policy or trial session and returns both
// its handle and the nonceTPM the TPM assigned to it.
func startPolicySecretSession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) (tpm2.TPMHandle, []byte) {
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
	return r.SessionHandle, append([]byte(nil), r.NonceTPM.Buffer...)
}

func policySecretParams(nonceTPM, cpHashA, policyRef []byte, expiration uint32) []byte {
	var p []byte
	b2 := func(b []byte) {
		p = binary.BigEndian.AppendUint16(p, uint16(len(b)))
		p = append(p, b...)
	}
	b2(nonceTPM)
	b2(cpHashA)
	b2(policyRef)
	p = binary.BigEndian.AppendUint32(p, expiration)
	return p
}

// rawPolicySecretCommand builds a PolicySecret command with an empty password
// authorization on authHandle and an arbitrary raw parameter area.
func rawPolicySecretCommand(authHandle, policySession tpm2.TPMHandle, params []byte) []byte {
	return policySecretPasswordCommand(authHandle, policySession, nil, params)
}

func policySecretPasswordCommand(authHandle, policySession tpm2.TPMHandle, nonce, params []byte) []byte {
	cmd := make([]byte, 10)
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(tpm2.TPMCCPolicySecret))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(authHandle))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(policySession))
	a := tpm2.Marshal(tpm2.TPMSAuthCommand{Handle: tpm2.TPMRSPW, Nonce: tpm2.TPM2BNonce{Buffer: nonce}})
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(a)))
	cmd = append(cmd, a...)
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	return cmd
}

func sendRawPolicySecretRC(t *testing.T, tr transport.TPM, cmd []byte) uint32 {
	t.Helper()
	out, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("Send(PolicySecret): %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("Send(PolicySecret) returned %d bytes", len(out))
	}
	return binary.BigEndian.Uint32(out[6:10])
}

// activateCredentialCPHash computes the cpHash of ActivateCredential for one
// policyActivation, independently of the package.
func activateCredentialCPHash(a *policyActivation) []byte {
	h := sha256.New()
	var cc [4]byte
	binary.BigEndian.PutUint32(cc[:], uint32(tpm2.TPMCCActivateCredential))
	h.Write(cc[:])
	h.Write(a.ak.Name.Buffer)
	h.Write(a.ek.Name.Buffer)
	var sz [2]byte
	binary.BigEndian.PutUint16(sz[:], uint16(len(a.id)))
	h.Write(sz[:])
	h.Write(a.id)
	binary.BigEndian.PutUint16(sz[:], uint16(len(a.sec)))
	h.Write(sz[:])
	h.Write(a.sec)
	return h.Sum(nil)
}

func TestPolicySecretNonceTPMValidation(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-nonce")))
	tr := s.Transport()
	ps, nonceTPM := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
	wrong := append([]byte(nil), nonceTPM...)
	wrong[0] ^= 0xff

	_, err := (tpm2.PolicySecret{
		AuthHandle:    tpm2.TPMRHEndorsement,
		PolicySession: ps,
		NonceTPM:      tpm2.TPM2BNonce{Buffer: wrong},
	}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCNonce) {
		t.Fatalf("mismatched nonceTPM: %v, want TPM_RC_NONCE", err)
	}
	wantPolicyRC(t, "mismatched nonceTPM", err, 0x1cf) // TPM_RC_NONCE | parameter 1
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
		t.Fatalf("refused nonceTPM changed the policy digest to %x", d)
	}

	if _, err := (tpm2.PolicySecret{
		AuthHandle:    tpm2.TPMRHEndorsement,
		PolicySession: ps,
		NonceTPM:      tpm2.TPM2BNonce{Buffer: nonceTPM},
	}).Execute(tr); err != nil {
		t.Fatalf("matching nonceTPM: %v", err)
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
		t.Fatalf("policy digest after valid nonceTPM = %x, want EK authPolicy", d)
	}
}

func TestPolicySecretCPHashBinding(t *testing.T) {
	t.Run("success-with-empty-request-auth", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-cphash-ok")))
		tr := s.Transport()
		a := newPolicyActivation(t, tr)
		ps, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
		cp := activateCredentialCPHash(a)
		if _, err := (tpm2.PolicySecret{
			AuthHandle:    tpm2.TPMRHEndorsement,
			PolicySession: ps,
			CPHashA:       tpm2.TPM2BDigest{Buffer: cp},
		}).Execute(tr); err != nil {
			t.Fatalf("PolicySecret with cpHashA: %v", err)
		}
		got, err := a.activate(true, nil, ps)
		if err != nil {
			t.Fatalf("ActivateCredential with bound cpHash and empty auth: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		if !bytes.Equal(got, a.secret) {
			t.Fatalf("recovered %q, want %q", got, a.secret)
		}
	})

	t.Run("mismatch-refuses-without-commit", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-cphash-bad")))
		tr := s.Transport()
		a := newPolicyActivation(t, tr)
		ps, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
		cp := activateCredentialCPHash(a)
		if _, err := (tpm2.PolicySecret{
			AuthHandle:    tpm2.TPMRHEndorsement,
			PolicySession: ps,
			CPHashA:       tpm2.TPM2BDigest{Buffer: cp},
		}).Execute(tr); err != nil {
			t.Fatalf("PolicySecret with cpHashA: %v", err)
		}

		// Change the credential blob, which changes the command cpHash while
		// leaving the session's policy digest valid for the EK.
		other := *a
		other.id = append([]byte(nil), a.id...)
		other.id[len(other.id)-1] ^= 0xff
		_, err := other.activate(true, nil, ps)
		wantPolicyRC(t, "cpHash mismatch with empty auth", err, 0xa9d) // TPM_RC_POLICY_FAIL, second authorization
		if d := policyDigest(t, tr, ps); !bytes.Equal(d, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
			t.Fatalf("refused cpHash changed the policy digest to %x", d)
		}

		// The original command still matches the stored cpHash.
		got, err := a.activate(true, nil, ps)
		if err != nil {
			t.Fatalf("original command after cpHash refusal: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		if !bytes.Equal(got, a.secret) {
			t.Fatalf("recovered %q, want %q", got, a.secret)
		}
	})

	t.Run("wrong-digest-length-is-size-parameter-2", func(t *testing.T) {
		s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-cphash-size")))
		tr := s.Transport()
		ps, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
		_, err := (tpm2.PolicySecret{
			AuthHandle:    tpm2.TPMRHEndorsement,
			PolicySession: ps,
			CPHashA:       tpm2.TPM2BDigest{Buffer: make([]byte, 31)},
		}).Execute(tr)
		if !errors.Is(err, tpm2.TPMRCSize) {
			t.Fatalf("short cpHashA: %v, want TPM_RC_SIZE", err)
		}
		wantPolicyRC(t, "short cpHashA", err, 0x2d5) // TPM_RC_SIZE | parameter 2
		if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
			t.Fatalf("refused cpHashA changed the policy digest to %x", d)
		}
	})
}

func TestPolicySecretTrialIgnoresNonceCPHashAndExpiration(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-trial")))
	tr := s.Transport()
	trSess, nonceTPM := startPolicySecretSession(t, tr, tpm2.TPMSETrial)
	wrongNonce := append([]byte(nil), nonceTPM...)
	wrongNonce[0] ^= 0xff
	params := policySecretParams(wrongNonce, []byte{0x01, 0x02, 0x03}, nil, 5000)
	if rc := sendRawPolicySecretRC(t, tr, rawPolicySecretCommand(tpm2.TPMRHEndorsement, trSess, params)); rc != 0 {
		t.Fatalf("trial PolicySecret ignored-field rc = 0x%03x, want success", rc)
	}
	if d := policyDigest(t, tr, trSess); !bytes.Equal(d, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
		t.Fatalf("trial digest = %x, want EK authPolicy", d)
	}
}

func TestPolicySecretRejectsOversizedB2Fields(t *testing.T) {
	oversized := bytes.Repeat([]byte{0x55}, 65)
	for _, tc := range []struct {
		name string
		typ  tpm2.TPMSE
	}{
		{"real", tpm2.TPMSEPolicy},
		{"trial", tpm2.TPMSETrial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-b2-"+tc.name)))
			tr := s.Transport()
			ps, _ := startPolicySecretSession(t, tr, tc.typ)
			cases := []struct {
				name string
				args func() ([]byte, []byte, []byte)
				want uint32
			}{
				{"nonceTPM", func() ([]byte, []byte, []byte) { return oversized, nil, nil }, 0x1d5},
				{"cpHashA", func() ([]byte, []byte, []byte) { return nil, oversized, nil }, 0x2d5},
				{"policyRef", func() ([]byte, []byte, []byte) { return nil, nil, oversized }, 0x3d5},
			}
			for _, field := range cases {
				n, c, p := field.args()
				_, err := (tpm2.PolicySecret{
					AuthHandle:    tpm2.TPMRHEndorsement,
					PolicySession: ps,
					NonceTPM:      tpm2.TPM2BNonce{Buffer: n},
					CPHashA:       tpm2.TPM2BDigest{Buffer: c},
					PolicyRef:     tpm2.TPM2BNonce{Buffer: p},
				}).Execute(tr)
				if !errors.Is(err, tpm2.TPMRCSize) {
					t.Fatalf("%s oversized: %v, want TPM_RC_SIZE", field.name, err)
				}
				wantPolicyRC(t, field.name+" oversized", err, field.want)
				if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
					t.Fatalf("%s oversized changed the digest to %x", field.name, d)
				}
			}
		})
	}
}

func TestPolicySecretRejectsMalformedAndTrailing(t *testing.T) {
	valid := policySecretParams(nil, nil, nil, 0)
	malformedTruncated := valid[:len(valid)-2]
	malformedB2 := []byte{0x00, 0x08, 0x01, 0x02}
	trailing := append(append([]byte(nil), valid...), 0x99)

	for _, tc := range []struct {
		name string
		typ  tpm2.TPMSE
	}{
		{"real", tpm2.TPMSEPolicy},
		{"trial", tpm2.TPMSETrial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-malformed-"+tc.name)))
			tr := s.Transport()
			ps, _ := startPolicySecretSession(t, tr, tc.typ)
			for _, c := range []struct {
				name   string
				params []byte
				want   tpm2.TPMRC
			}{
				{"truncated", malformedTruncated, tpm2.TPMRCCommandSize},
				{"truncated-TPM2B", malformedB2, tpm2.TPMRCCommandSize},
				{"trailing", trailing, tpm2.TPMRCSize},
			} {
				cmd := rawPolicySecretCommand(tpm2.TPMRHEndorsement, ps, c.params)
				if rc := sendRawPolicySecretRC(t, tr, cmd); rc != uint32(c.want) {
					t.Fatalf("%s rc = %#x, want %#x", c.name, rc, uint32(c.want))
				}
				if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
					t.Fatalf("%s changed the digest to %x", c.name, d)
				}
			}
		})
	}
}

func TestPolicySecretRejectsTicketRequestOnRealSession(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("policy-secret-expiration")))
	tr := s.Transport()
	ps, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
	_, err := (tpm2.PolicySecret{
		AuthHandle:    tpm2.TPMRHEndorsement,
		PolicySession: ps,
		Expiration:    -100,
	}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("nonzero expiration: %v, want TPM_RC_VALUE", err)
	}
	wantPolicyRC(t, "nonzero expiration", err, 0x4c4) // TPM_RC_VALUE | parameter 4
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, make([]byte, 32)) {
		t.Fatalf("refused expiration changed the digest to %x", d)
	}
}

func TestPolicySecretConstraints(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newTPM(t, tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithSeed([]byte("secret-constraints")))
	tr := s.Transport()
	a := newPolicyActivation(t, tr)
	now = now.Add(8 * time.Second)
	ps, nonce := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
	req := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: ps, Expiration: 1}
	_, err := req.Execute(tr)
	wantPolicyRC(t, "absolute expired", err, 0x4e3)
	req.NonceTPM.Buffer = nonce
	req.CPHashA.Buffer = activateCredentialCPHash(a)
	if _, err := req.Execute(tr); err != nil {
		t.Fatal(err)
	}
	before := policyDigest(t, tr, ps)
	req.CPHashA.Buffer[0] ^= 1
	_, err = req.Execute(tr)
	wantPolicyRC(t, "conflicting restriction", err, uint32(tpm2.TPMRCCPHash))
	if !bytes.Equal(before, policyDigest(t, tr, ps)) {
		t.Fatal("refusal changed policy")
	}
	now = now.Add(1001 * time.Millisecond)
	_, err = a.activate(true, nil, ps)
	wantPolicyRC(t, "expired policy at use", err, 0xaa3)
}

// The nonce of the password session is independent of PolicySecret's
// nonceTPM parameter. Enrollment checks it before updating the policy.
func TestEnrollmentPasswordNonce(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("password-nonce")))
	tr := s.Transport()
	h, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
	params := policySecretParams(nil, nil, nil, 0)
	for _, tc := range []struct {
		n    int
		want uint32
	}{{65, 0x995}, {1, 0x98f}, {0, 0}} {
		cmd := policySecretPasswordCommand(tpm2.TPMRHEndorsement, h, make([]byte, tc.n), params)
		if got := sendRawPolicySecretRC(t, tr, cmd); got != tc.want {
			t.Fatalf("nonce length %d: rc=%#x, want %#x", tc.n, got, tc.want)
		}
		if unchanged := bytes.Equal(policyDigest(t, tr, h), make([]byte, 32)); unchanged != (tc.want != 0) {
			t.Fatalf("nonce length %d: unexpected policy state", tc.n)
		}
	}
}
