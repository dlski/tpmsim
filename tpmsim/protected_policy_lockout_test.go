package tpmsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	protectedPolicyLockoutCredIndex   tpm2.TPMHandle = 0x01500171
	protectedPolicyLockoutPolicyIndex tpm2.TPMHandle = 0x01500172
	protectedPolicyLockoutNoDAIndex   tpm2.TPMHandle = 0x01500173
)

func protectedPolicyLockoutPolicyHash(state []byte, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write(state)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func protectedPolicyLockoutCCBytes(cc tpm2.TPMCC) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(cc))
}

type protectedPolicyLockoutRawSession struct {
	handle   tpm2.TPMHandle
	nonce    []byte
	attrs    tpm2.TPMASession
	auth     []byte
	nonceTPM tpm2.TPM2BNonce
}

func (s *protectedPolicyLockoutRawSession) Init(transport.TPM) error           { return nil }
func (s *protectedPolicyLockoutRawSession) CleanupFailure(transport.TPM) error { return nil }
func (s *protectedPolicyLockoutRawSession) NonceTPM() tpm2.TPM2BNonce          { return s.nonceTPM }
func (s *protectedPolicyLockoutRawSession) NewNonceCaller() error              { return nil }
func (s *protectedPolicyLockoutRawSession) IsEncryption() bool                 { return false }
func (s *protectedPolicyLockoutRawSession) IsDecryption() bool                 { return false }
func (s *protectedPolicyLockoutRawSession) Encrypt([]byte) error               { return nil }
func (s *protectedPolicyLockoutRawSession) Decrypt([]byte) error               { return nil }
func (s *protectedPolicyLockoutRawSession) Handle() tpm2.TPMHandle             { return s.handle }
func (s *protectedPolicyLockoutRawSession) Authorize(tpm2.TPMCC, []byte, []byte, []tpm2.TPM2BName, int) (*tpm2.TPMSAuthCommand, error) {
	return &tpm2.TPMSAuthCommand{
		Handle:        s.handle,
		Nonce:         tpm2.TPM2BNonce{Buffer: s.nonce},
		Attributes:    s.attrs,
		Authorization: tpm2.TPM2BData{Buffer: s.auth},
	}, nil
}
func (s *protectedPolicyLockoutRawSession) Validate(_ tpm2.TPMRC, _ tpm2.TPMCC, _ []byte, _ []tpm2.TPM2BName, _ int, auth *tpm2.TPMSAuthResponse) error {
	s.nonceTPM = auth.Nonce
	return nil
}

func protectedPolicyLockoutOpen(t *testing.T, seed string) *TPM {
	t.Helper()
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, WithSeed([]byte(seed)))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func protectedPolicyLockoutDACommand(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, auth, params []byte) tpm2.TPMRC {
	t.Helper()
	var area []byte
	session := tpm2.TPMSAuthCommand{Handle: tpm2.TPMRSPW, Authorization: tpm2.TPM2BData{Buffer: auth}}
	area = append(area, tpm2.Marshal(session)...)
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(tpm2.TPMRHLockout))
	body = binary.BigEndian.AppendUint32(body, uint32(len(area)))
	body = append(body, area...)
	body = append(body, params...)
	cmd := make([]byte, 10, 10+len(body))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(10+len(body)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	cmd = append(cmd, body...)
	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("TPM2 command %#x: %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("TPM2 command %#x returned %d bytes", uint32(cc), len(rsp))
	}
	return tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10]))
}

func protectedPolicyLockoutDAParams(failures, interval, recovery uint32) []byte {
	var params []byte
	for _, n := range []uint32{failures, interval, recovery} {
		params = binary.BigEndian.AppendUint32(params, n)
	}
	return params
}

func protectedPolicyLockoutSetDA(t *testing.T, tr transport.TPM, failures, interval, recovery uint32) {
	t.Helper()
	if rc := protectedPolicyLockoutDACommand(t, tr, tpm2.TPMCCDictionaryAttackParameters, nil,
		protectedPolicyLockoutDAParams(failures, interval, recovery)); rc != 0 {
		t.Fatalf("DictionaryAttackParameters(%d,%d,%d): %v", failures, interval, recovery, rc)
	}
}

func protectedPolicyLockoutResetDA(t *testing.T, tr transport.TPM, auth []byte) tpm2.TPMRC {
	t.Helper()
	return protectedPolicyLockoutDACommand(t, tr, tpm2.TPMCCDictionaryAttackLockReset, auth, nil)
}

func protectedPolicyLockoutDAState(t *testing.T, tr transport.TPM) [4]uint32 {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTLockoutCounter),
		PropertyCount: 4,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(DA properties): %v", err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatalf("GetCapability properties: %v", err)
	}
	if len(props.TPMProperty) != 4 {
		t.Fatalf("incomplete DA properties: %+v", props)
	}
	var out [4]uint32
	for i, p := range props.TPMProperty {
		if want := tpm2.TPMPTLockoutCounter + tpm2.TPMPT(i); p.Property != want {
			t.Fatalf("property %#x: want %#x, got %+v", want, p.Property, p)
		}
		out[i] = p.Value
	}
	return out
}

func protectedPolicyLockoutWantDA(t *testing.T, tr transport.TPM, failures, tries, interval, recovery uint32) {
	t.Helper()
	got := protectedPolicyLockoutDAState(t, tr)
	want := [4]uint32{failures, tries, interval, recovery}
	if got != want {
		t.Fatalf("DA properties = %v, want %v", got, want)
	}
}

func protectedPolicyLockoutDefine(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, policy, auth, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		Attributes: attrs,
		DataSize:   uint16(len(data)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		Auth:       tpm2.TPM2BAuth{Buffer: append([]byte(nil), auth...)},
		PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NVDefineSpace(0x%x): %v", uint32(idx), err)
	}
	public, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NVReadPublic(0x%x): %v", uint32(idx), err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: public.NVName}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: append([]byte(nil), data...)},
	}).Execute(tr); err != nil {
		t.Fatalf("NVWrite(0x%x): %v", uint32(idx), err)
	}
	public, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NVReadPublic after write(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: public.NVName}
}

func protectedPolicyLockoutDirectRead(tr transport.TPM, named tpm2.NamedHandle, auth []byte, size int) ([]byte, error) {
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(auth)},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), rsp.Data.Buffer...), nil
}

func protectedPolicyLockoutOwnerRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, size int) []byte {
	t.Helper()
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("owner NVRead(0x%x): %v", uint32(named.Handle), err)
	}
	return append([]byte(nil), rsp.Data.Buffer...)
}

func protectedPolicyLockoutStartPolicy(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
	t.Helper()
	rsp, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession(%v): %v", typ, err)
	}
	return rsp.SessionHandle
}

func protectedPolicyLockoutPolicyResult(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, sess tpm2.TPMHandle, params []byte) tpm2.TPMRC {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(14+len(params)))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(sess))
	cmd = append(cmd, params...)
	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("TPM2 command %#x: %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("TPM2 command %#x returned %d bytes", uint32(cc), len(rsp))
	}
	return tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10]))
}

func protectedPolicyLockoutPolicyCommand(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, sess tpm2.TPMHandle, params []byte) {
	t.Helper()
	if rc := protectedPolicyLockoutPolicyResult(t, tr, cc, sess, params); rc != 0 {
		t.Fatalf("TPM2 command %#x returned %v", uint32(cc), rc)
	}
}

func protectedPolicyLockoutRawPolicySession(handle tpm2.TPMHandle, auth []byte) *protectedPolicyLockoutRawSession {
	return &protectedPolicyLockoutRawSession{
		handle: handle,
		nonce:  bytes.Repeat([]byte{0x22}, 32),
		attrs:  tpm2.TPMASession{ContinueSession: true},
		auth:   append([]byte(nil), auth...),
	}
}

func protectedPolicyLockoutRawRead(tr transport.TPM, named tpm2.NamedHandle, sess *protectedPolicyLockoutRawSession, size int) ([]byte, error) {
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: sess},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), rsp.Data.Buffer...), nil
}

func protectedPolicyLockoutPolicyAuthValueRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, auth []byte, size int) ([]byte, error) {
	t.Helper()
	sess, closeSess, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 32, tpm2.Auth(auth))
	if err != nil {
		t.Fatalf("PolicySession(PolicyAuthValue): %v", err)
	}
	defer closeSess()
	if _, err := (tpm2.PolicyAuthValue{PolicySession: sess.Handle()}).Execute(tr); err != nil {
		t.Fatalf("PolicyAuthValue: %v", err)
	}
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: sess},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), rsp.Data.Buffer...), nil
}

// go-tpm v0.9.8 has no typed PolicyPassword command.
func protectedPolicyLockoutPasswordRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, auth []byte, size int) ([]byte, error) {
	t.Helper()
	ps := protectedPolicyLockoutStartPolicy(t, tr, tpm2.TPMSEPolicy)
	defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
	protectedPolicyLockoutPolicyCommand(t, tr, tpm2.TPMCCPolicyPassword, ps, nil)
	sess := protectedPolicyLockoutRawPolicySession(ps, auth)
	return protectedPolicyLockoutRawRead(tr, named, sess, size)
}

func protectedPolicyLockoutPolicyOnlyRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, size int) ([]byte, error) {
	t.Helper()
	ps := protectedPolicyLockoutStartPolicy(t, tr, tpm2.TPMSEPolicy)
	defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCNVRead}).Execute(tr); err != nil {
		t.Fatalf("PolicyCommandCode(NV_Read): %v", err)
	}
	sess := protectedPolicyLockoutRawPolicySession(ps, nil)
	return protectedPolicyLockoutRawRead(tr, named, sess, size)
}

func protectedPolicyLockoutRC(err error) uint32 {
	if err == nil {
		return 0
	}
	var rc tpm2.TPMRC
	if errors.As(err, &rc) {
		return uint32(rc)
	}
	return 0xffffffff
}

func protectedPolicyLockoutWantRC(t *testing.T, what string, err error, want uint32) {
	t.Helper()
	if got := protectedPolicyLockoutRC(err); got != want {
		t.Fatalf("%s: rc=0x%03x, want 0x%03x (%v)", what, got, want, err)
	}
}

func protectedPolicyLockoutWantData(t *testing.T, what string, got, want []byte, err error, wantRC uint32) {
	t.Helper()
	protectedPolicyLockoutWantRC(t, what, err, wantRC)
	if err == nil && !bytes.Equal(got, want) {
		t.Fatalf("%s: data=%q, want %q", what, got, want)
	}
}

func protectedPolicyLockoutSetup(t *testing.T, tr transport.TPM) (secret []byte, data []byte, cred tpm2.NamedHandle, noDA tpm2.NamedHandle) {
	t.Helper()
	secret = []byte("protected-nv-secret")
	data = []byte("protected-nv-data")
	authPolicy := protectedPolicyLockoutPolicyHash(make([]byte, 32), protectedPolicyLockoutCCBytes(tpm2.TPMCCPolicyAuthValue))
	attrs := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, PolicyRead: true}
	cred = protectedPolicyLockoutDefine(t, tr, protectedPolicyLockoutCredIndex, attrs, authPolicy[:], secret, data)
	noDAAttrs := attrs
	noDAAttrs.NoDA = true
	noDA = protectedPolicyLockoutDefine(t, tr, protectedPolicyLockoutNoDAIndex, noDAAttrs, authPolicy[:], secret, data)
	return secret, data, cred, noDA
}

// TestProtectedPolicyLockout checks that using a DA-protected entity's
// credential through a policy session obeys ordinary dictionary-attack
// lockout, while policy-only and NoDA paths retain their separate rules.
func TestProtectedPolicyLockout(t *testing.T) {
	t.Run("zero-threshold", func(t *testing.T) {
		s := protectedPolicyLockoutOpen(t, "protected-policy-lockout-zero")
		tr := s.Transport()
		secret, data, cred, _ := protectedPolicyLockoutSetup(t, tr)
		got, err := protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct before zero threshold", got, data, err, 0)
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue before zero threshold", got, data, err, 0)

		protectedPolicyLockoutSetDA(t, tr, 0, 600, 900)
		protectedPolicyLockoutWantDA(t, tr, 0, 0, 600, 900)
		if !s.device.da.InLockout {
			t.Fatal("zero threshold did not enter lockout")
		}

		got, err = protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct under zero threshold", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue under zero threshold", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPasswordRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyPassword under zero threshold", got, data, err, uint32(tpm2.TPMRCLockout))

		protectedPolicyLockoutWantDA(t, tr, 0, 0, 600, 900)
		if s.device.da.FailureCount != 0 || !s.device.da.InLockout {
			t.Fatalf("DA state after zero-threshold refusals: %+v", s.device.da)
		}
		if got := protectedPolicyLockoutOwnerRead(t, tr, cred, len(data)); !bytes.Equal(got, data) {
			t.Fatalf("data after zero-threshold refusals = %q, want %q", got, data)
		}
		if n := s.device.nv.lookup(cred.Handle); n == nil || !bytes.Equal(n.Data, data) {
			t.Fatalf("stored NV data after zero-threshold refusals = %q", n.Data)
		}

		protectedPolicyLockoutSetDA(t, tr, 2, 600, 900)
		protectedPolicyLockoutWantDA(t, tr, 0, 2, 600, 900)
		if s.device.da.InLockout {
			t.Fatal("positive threshold did not clear zero-threshold lockout")
		}
		got, err = protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct after restoring positive threshold", got, data, err, 0)
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue after restoring positive threshold", got, data, err, 0)
	})

	t.Run("positive-threshold", func(t *testing.T) {
		s := protectedPolicyLockoutOpen(t, "protected-policy-lockout-positive")
		tr := s.Transport()
		secret, data, cred, noDA := protectedPolicyLockoutSetup(t, tr)
		policyOnlyPolicy := protectedPolicyLockoutPolicyHash(make([]byte, 32),
			protectedPolicyLockoutCCBytes(tpm2.TPMCCPolicyCommandCode), protectedPolicyLockoutCCBytes(tpm2.TPMCCNVRead))
		policyData := []byte("policy-only-data")
		policyOnly := protectedPolicyLockoutDefine(t, tr, protectedPolicyLockoutPolicyIndex,
			tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, PolicyRead: true},
			policyOnlyPolicy[:], nil, policyData)
		protectedPolicyLockoutSetDA(t, tr, 2, 600, 900)

		got, err := protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct before lockout", got, data, err, 0)
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue before lockout", got, data, err, 0)
		got, err = protectedPolicyLockoutPasswordRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyPassword before lockout", got, data, err, 0)

		wrong := []byte("wrong-auth-value")
		for _, wantFailures := range []uint32{1, 2} {
			_, err = protectedPolicyLockoutDirectRead(tr, cred, wrong, len(data))
			wantAuthFail := uint32(tpm2.TPMRCAuthFail) | 0x800 | (1 << 8)
			protectedPolicyLockoutWantRC(t, "ordinary failed authorization", err, wantAuthFail)
			protectedPolicyLockoutWantDA(t, tr, wantFailures, 2, 600, 900)
		}

		got, err = protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct during lockout", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue during lockout", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPasswordRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyPassword during lockout", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, wrong, len(data))
		protectedPolicyLockoutWantData(t, "wrong PolicyAuthValue during lockout", got, data, err, uint32(tpm2.TPMRCLockout))
		got, err = protectedPolicyLockoutPasswordRead(t, tr, cred, wrong, len(data))
		protectedPolicyLockoutWantData(t, "wrong PolicyPassword during lockout", got, data, err, uint32(tpm2.TPMRCLockout))

		protectedPolicyLockoutWantDA(t, tr, 2, 2, 600, 900)
		if s.device.da.FailureCount != 2 || !s.device.da.InLockout {
			t.Fatalf("DA state after lockout refusals: %+v", s.device.da)
		}
		if got := protectedPolicyLockoutOwnerRead(t, tr, cred, len(data)); !bytes.Equal(got, data) {
			t.Fatalf("data after lockout refusals = %q, want %q", got, data)
		}
		if n := s.device.nv.lookup(cred.Handle); n == nil || !bytes.Equal(n.Data, data) {
			t.Fatalf("stored NV data after lockout refusals = %q", n.Data)
		}

		got, err = protectedPolicyLockoutPolicyOnlyRead(t, tr, policyOnly, len(policyData))
		protectedPolicyLockoutWantData(t, "policy-only during lockout", got, policyData, err, 0)

		got, err = protectedPolicyLockoutDirectRead(tr, noDA, secret, len(data))
		protectedPolicyLockoutWantData(t, "NoDA direct during lockout", got, data, err, 0)
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, noDA, secret, len(data))
		protectedPolicyLockoutWantData(t, "NoDA PolicyAuthValue during lockout", got, data, err, 0)

		_, err = protectedPolicyLockoutDirectRead(tr, noDA, wrong, len(data))
		wantBadAuth := uint32(tpm2.TPMRCBadAuth) | 0x800 | (1 << 8)
		protectedPolicyLockoutWantRC(t, "NoDA wrong direct", err, wantBadAuth)
		if s.device.nv.lookup(noDA.Handle).Auth == nil {
			t.Fatal("missing NoDA credential")
		}
		protectedPolicyLockoutWantDA(t, tr, 2, 2, 600, 900)

		trial := protectedPolicyLockoutStartPolicy(t, tr, tpm2.TPMSETrial)
		trialSess := protectedPolicyLockoutRawPolicySession(trial, nil)
		_, err = protectedPolicyLockoutRawRead(tr, cred, trialSess, len(data))
		wantAttributes := uint32(tpm2.TPMRCAttributes) | 0x800 | (1 << 8)
		protectedPolicyLockoutWantRC(t, "trial session during lockout", err, wantAttributes)
		(tpm2.FlushContext{FlushHandle: trial}).Execute(tr)
		protectedPolicyLockoutWantDA(t, tr, 2, 2, 600, 900)

		if rc := protectedPolicyLockoutResetDA(t, tr, nil); rc != 0 {
			t.Fatalf("DictionaryAttackLockReset during lockout: %v", rc)
		}
		protectedPolicyLockoutWantDA(t, tr, 0, 2, 600, 900)
		if s.device.da.InLockout || s.device.da.FailureCount != 0 {
			t.Fatalf("DA state after lockout reset: %+v", s.device.da)
		}
		got, err = protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct after lockout reset", got, data, err, 0)
		got, err = protectedPolicyLockoutPolicyAuthValueRead(t, tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "PolicyAuthValue after lockout reset", got, data, err, 0)
	})

	t.Run("separate-lockout-auth", func(t *testing.T) {
		s := protectedPolicyLockoutOpen(t, "protected-policy-lockout-separate")
		tr := s.Transport()
		secret, data, cred, _ := protectedPolicyLockoutSetup(t, tr)
		protectedPolicyLockoutSetDA(t, tr, 2, 600, 900)
		wrong := []byte("wrong-auth-value")
		for _, wantFailures := range []uint32{1, 2} {
			_, err := protectedPolicyLockoutDirectRead(tr, cred, wrong, len(data))
			wantAuthFail := uint32(tpm2.TPMRCAuthFail) | 0x800 | (1 << 8)
			protectedPolicyLockoutWantRC(t, "ordinary failed authorization", err, wantAuthFail)
			protectedPolicyLockoutWantDA(t, tr, wantFailures, 2, 600, 900)
		}

		// Wrong lockoutAuth uses its own recovery path, not the ordinary failure count.
		rc := protectedPolicyLockoutResetDA(t, tr, []byte("wrong-lockout-auth"))
		if uint32(rc) != uint32(tpm2.TPMRCAuthFail)|0x800|(1<<8) {
			t.Fatalf("wrong lockoutAuth: rc=0x%03x, want 0x%03x", uint32(rc), uint32(tpm2.TPMRCAuthFail)|0x800|(1<<8))
		}
		protectedPolicyLockoutWantDA(t, tr, 2, 2, 600, 900)
		if !s.device.da.RecoveryDisabled || s.device.da.RecoveryRemaining != 900_000 {
			t.Fatalf("separate lockoutAuth recovery state: %+v", s.device.da)
		}
		if got := protectedPolicyLockoutOwnerRead(t, tr, cred, len(data)); !bytes.Equal(got, data) {
			t.Fatalf("data after wrong lockoutAuth = %q, want %q", got, data)
		}

		// Once lockoutAuth is disabled, even the right lockoutAuth is refused.
		rc = protectedPolicyLockoutResetDA(t, tr, nil)
		if uint32(rc) != uint32(tpm2.TPMRCLockout) {
			t.Fatalf("correct lockoutAuth while recovery disabled: rc=0x%03x, want 0x%03x", uint32(rc), uint32(tpm2.TPMRCLockout))
		}
		protectedPolicyLockoutWantDA(t, tr, 2, 2, 600, 900)
		got, err := protectedPolicyLockoutDirectRead(tr, cred, secret, len(data))
		protectedPolicyLockoutWantData(t, "direct during ordinary lockout", got, data, err, uint32(tpm2.TPMRCLockout))
	})
}
