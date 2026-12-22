package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func changeAuthOpen(t *testing.T, seed string, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(tpmsim.WithSeed([]byte(seed)))
	b.With(opts...)
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func changeAuthCreatePrimary(t *testing.T, tr transport.TPM, hier tpm2.TPMHandle, tmpl tpm2.TPMTPublic) *tpm2.CreatePrimaryResponse {
	t.Helper()
	r, err := (tpm2.CreatePrimary{PrimaryHandle: hier, InPublic: tpm2.New2B(tmpl)}).Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	return r
}

func changeAuthSign(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, auth, data []byte) error {
	t.Helper()
	h, err := (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: data},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	_, err = (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(auth)},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr)
	return err
}

func changeAuthUnseal(tr transport.TPM, named tpm2.NamedHandle, auth []byte) (*tpm2.UnsealResponse, error) {
	return (tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(auth)},
	}).Execute(tr)
}

func changeAuthErrRC(t *testing.T, err error) uint32 {
	t.Helper()
	if err == nil {
		return 0
	}
	var code tpm2.TPMRC
	if !errors.As(err, &code) {
		t.Fatalf("%v is not a TPM_RC", err)
	}
	return uint32(code)
}

func changeAuthIsRC(raw uint32, base tpm2.TPMRC) bool {
	return tpm2.TPMRC(raw).Is(base)
}

func TestChangeAuthObjectChildReauth(t *testing.T) {
	s := changeAuthOpen(t, "change-auth-object-child")
	tr := s.Transport()

	parent := changeAuthCreatePrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}

	childTmpl := signTemplate(tpm2.TPMAlgECC)
	childTmpl.ObjectAttributes.NoDA = true
	oldAuth := []byte("old-child-auth")
	newAuth := []byte("new-child-auth")
	cr, err := (tpm2.Create{
		ParentHandle: parentNamed,
		InPublic:     tpm2.New2B(childTmpl),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: oldAuth},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	lr, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	loaded := tpm2.NamedHandle{Handle: lr.ObjectHandle, Name: lr.Name}

	if err := changeAuthSign(t, tr, loaded, oldAuth, []byte("before")); err != nil {
		t.Fatalf("Sign with original auth: %v", err)
	}
	if err := changeAuthSign(t, tr, loaded, []byte("wrong-auth"), []byte("before")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("Sign with wrong auth: %v, want TPM_RC_BAD_AUTH", err)
	}

	wrongAttempt := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth([]byte("wrong-auth"))},
		ParentHandle: parentNamed,
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}
	if _, err := wrongAttempt.Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("ObjectChangeAuth with wrong auth: %v, want TPM_RC_BAD_AUTH", err)
	}
	if err := changeAuthSign(t, tr, loaded, oldAuth, []byte("after-wrong")); err != nil {
		t.Fatalf("old auth after wrong ObjectChangeAuth: %v", err)
	}

	// A value longer than the object's NameAlg digest is rejected before output.
	tooLong := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth(oldAuth)},
		ParentHandle: parentNamed,
		NewAuth:      tpm2.TPM2BAuth{Buffer: bytes.Repeat([]byte{0x5a}, 33)},
	}
	_, err = tooLong.Execute(tr)
	if got, want := changeAuthErrRC(t, err), uint32(tpm2.TPMRCSize)|0x40|(1<<8); got != want {
		t.Fatalf("oversize auth rc=0x%x, want parameter 1 size 0x%x", got, want)
	}
	if err := changeAuthSign(t, tr, loaded, oldAuth, []byte("after-size")); err != nil {
		t.Fatalf("old auth after rejected size: %v", err)
	}

	// A different parent object fails the parent identity check.
	otherParent := changeAuthCreatePrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.ECCSRKTemplate)
	wrongParent := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth(oldAuth)},
		ParentHandle: tpm2.NamedHandle{Handle: otherParent.ObjectHandle, Name: otherParent.Name},
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}
	_, err = wrongParent.Execute(tr)
	if got, want := changeAuthErrRC(t, err), uint32(tpm2.TPMRCType)|(2<<8); got != want {
		t.Fatalf("ObjectChangeAuth with wrong parent rc=0x%x, want 0x%x", got, want)
	}

	oca := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth(oldAuth)},
		ParentHandle: parentNamed,
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}
	rsp, err := oca.Execute(tr)
	if err != nil {
		t.Fatalf("ObjectChangeAuth: %v", err)
	}
	if len(rsp.OutPrivate.Buffer) == 0 {
		t.Fatal("ObjectChangeAuth returned an empty private area")
	}

	// The loaded child keeps the old auth; new auth applies only after reload.
	if err := changeAuthSign(t, tr, loaded, oldAuth, []byte("still-old")); err != nil {
		t.Fatalf("loaded child lost old auth: %v", err)
	}
	if err := changeAuthSign(t, tr, loaded, newAuth, []byte("not-yet")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("loaded child accepted new auth before reload: %v", err)
	}

	if _, err := (tpm2.FlushContext{FlushHandle: lr.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	reloaded, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    rsp.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load reauthorized child: %v", err)
	}
	if !bytes.Equal(reloaded.Name.Buffer, lr.Name.Buffer) {
		t.Fatalf("reloaded Name %x, want %x", reloaded.Name.Buffer, lr.Name.Buffer)
	}
	reloadedNamed := tpm2.NamedHandle{Handle: reloaded.ObjectHandle, Name: reloaded.Name}
	if err := changeAuthSign(t, tr, reloadedNamed, oldAuth, []byte("old-after")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("reloaded child accepted old auth: %v", err)
	}
	if err := changeAuthSign(t, tr, reloadedNamed, newAuth, []byte("new-after")); err != nil {
		t.Fatalf("reloaded child rejected new auth: %v", err)
	}
}

func TestChangeAuthObjectRefusesPrimary(t *testing.T) {
	s := changeAuthOpen(t, "change-auth-primary")
	tr := s.Transport()
	primary := changeAuthCreatePrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	other := changeAuthCreatePrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.ECCSRKTemplate)
	_, err := (tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: primary.ObjectHandle, Name: primary.Name, Auth: tpm2.PasswordAuth(nil)},
		ParentHandle: tpm2.NamedHandle{Handle: other.ObjectHandle, Name: other.Name},
		NewAuth:      tpm2.TPM2BAuth{Buffer: []byte("new")},
	}).Execute(tr)
	if got, want := changeAuthErrRC(t, err), uint32(tpm2.TPMRCType)|(2<<8); got != want {
		t.Fatalf("primary ObjectChangeAuth rc=0x%x, want 0x%x", got, want)
	}
}

type changeAuthRand struct {
	fail bool
	next byte
}

func (r *changeAuthRand) Read(p []byte) (int, error) {
	if r.fail {
		return 0, errors.New("change-auth entropy failure")
	}
	for i := range p {
		p[i] = r.next
		r.next++
	}
	return len(p), nil
}

func TestChangeAuthObjectSealed(t *testing.T) {
	rng := &changeAuthRand{}
	s := changeAuthOpen(t, "change-auth-sealed", tpmsim.WithRand(rng))
	tr := s.Transport()

	parent := changeAuthCreatePrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	secret := []byte("sealed data survives reauth")
	oldAuth := []byte("old-sealed-auth")
	newAuth := []byte("new-sealed-auth")
	pub := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true,
		},
	}
	cr, err := (tpm2.Create{
		ParentHandle: parentNamed,
		InPublic:     tpm2.New2B(pub),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: oldAuth},
			Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: secret}),
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create sealed: %v", err)
	}
	lr, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load sealed: %v", err)
	}
	loaded := tpm2.NamedHandle{Handle: lr.ObjectHandle, Name: lr.Name}
	before, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic before: %v", err)
	}
	if _, err := changeAuthUnseal(tr, loaded, oldAuth); err != nil {
		t.Fatalf("Unseal with original auth: %v", err)
	}

	oca := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth(oldAuth)},
		ParentHandle: parentNamed,
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}
	rng.fail = true
	if _, err := oca.Execute(tr); !errors.Is(err, tpm2.TPMRCFailure) {
		t.Fatalf("ObjectChangeAuth sealed entropy failure: %v, want TPM_RC_FAILURE", err)
	}
	rng.fail = false
	got, err := changeAuthUnseal(tr, loaded, oldAuth)
	if err != nil || !bytes.Equal(got.OutData.Buffer, secret) {
		t.Fatalf("old auth after entropy failure: %v", err)
	}

	rsp, err := oca.Execute(tr)
	if err != nil {
		t.Fatalf("ObjectChangeAuth sealed: %v", err)
	}
	after, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic after: %v", err)
	}
	if !bytes.Equal(before.Name.Buffer, after.Name.Buffer) {
		t.Fatalf("ObjectChangeAuth changed loaded public Name: %x -> %x", before.Name.Buffer, after.Name.Buffer)
	}
	if _, err := changeAuthUnseal(tr, loaded, newAuth); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("loaded sealed accepted new auth before reload: %v", err)
	}
	if _, err := changeAuthUnseal(tr, loaded, oldAuth); err != nil {
		t.Fatalf("loaded sealed lost old auth: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: lr.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	reloaded, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    rsp.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load reauthorized sealed child with original public: %v", err)
	}
	reloadedNamed := tpm2.NamedHandle{Handle: reloaded.ObjectHandle, Name: reloaded.Name}
	if _, err := changeAuthUnseal(tr, reloadedNamed, oldAuth); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("reloaded sealed accepted old auth: %v", err)
	}
	got, err = changeAuthUnseal(tr, reloadedNamed, newAuth)
	if err != nil || !bytes.Equal(got.OutData.Buffer, secret) {
		t.Fatalf("reloaded sealed with new auth: %v", err)
	}
}

func changeAuthPolicyDigest(t *testing.T, cc tpm2.TPMCC) []byte {
	t.Helper()
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewPolicyCalculator: %v", err)
	}
	if err := (tpm2.PolicyCommandCode{Code: cc}).Update(calc); err != nil {
		t.Fatalf("PolicyCommandCode.Update: %v", err)
	}
	return append([]byte(nil), calc.Hash().Digest...)
}

func changeAuthPolicySession(t *testing.T, tr transport.TPM, cc tpm2.TPMCC) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x33}, 32)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	if _, err := (tpm2.PolicyCommandCode{PolicySession: r.SessionHandle, Code: cc}).Execute(tr); err != nil {
		t.Fatalf("PolicyCommandCode: %v", err)
	}
	return r.SessionHandle
}

// changeAuthRawNV sends TPM2_NV_ChangeAuth because go-tpm v0.9.8 has the command
// code but no typed request. A nil policy handle selects a password session.
func changeAuthRawNV(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, newAuth []byte, policy *tpm2.TPMHandle, password []byte) (uint32, []byte) {
	t.Helper()
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(idx))
	var auth []byte
	if policy != nil {
		auth = binary.BigEndian.AppendUint32(auth, uint32(*policy))
		auth = binary.BigEndian.AppendUint16(auth, 32)
		auth = append(auth, bytes.Repeat([]byte{0x22}, 32)...)
		auth = append(auth, 0) // attributes: close policy session
		auth = binary.BigEndian.AppendUint16(auth, 0)
	} else {
		auth = binary.BigEndian.AppendUint32(auth, uint32(tpm2.TPMRSPW))
		auth = binary.BigEndian.AppendUint16(auth, 0)
		auth = append(auth, 0)
		auth = binary.BigEndian.AppendUint16(auth, uint16(len(password)))
		auth = append(auth, password...)
	}
	body = binary.BigEndian.AppendUint32(body, uint32(len(auth)))
	body = append(body, auth...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(newAuth)))
	body = append(body, newAuth...)

	cmd := make([]byte, 10)
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(10+len(body)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(tpm2.TPMCCNVChangeAuth))
	cmd = append(cmd, body...)
	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("Send(NV_ChangeAuth): %v", err)
	}
	if len(rsp) < 10 {
		t.Fatalf("Send(NV_ChangeAuth) returned %d bytes", len(rsp))
	}
	return binary.BigEndian.Uint32(rsp[6:10]), append([]byte(nil), rsp[10:]...)
}

func changeAuthReadNV(t *testing.T, s *tpmsim.TPM, named tpm2.NamedHandle, auth []byte, size uint16) ([]byte, error) {
	t.Helper()
	r, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(auth)},
		NVIndex:    named,
		Size:       size,
	}).Execute(s.Transport())
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), r.Data.Buffer...), nil
}

func TestChangeAuthNVPersistent(t *testing.T) {
	s := changeAuthOpen(t, "change-auth-nv")
	tr := s.Transport()
	const idx = tpm2.TPMHandle(0x01500131)
	policy := changeAuthPolicyDigest(t, tpm2.TPMCCNVChangeAuth)
	initial := []byte("nv-init")
	oldAuth := []byte("nv-old-auth")
	newAuth := []byte("nv-new-auth")

	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		Attributes: tpm2.TPMANV{
			OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true,
		},
		DataSize: uint16(len(initial)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		Auth:       tpm2.TPM2BAuth{Buffer: oldAuth},
		PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: initial},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	nrp, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(after write): %v", err)
	}
	named = tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}

	// ADMIN authorization requires a policy session; password authorization is refused.
	rc, _ := changeAuthRawNV(t, tr, idx, []byte("nv-password"), nil, oldAuth)
	if rc == 0 || !changeAuthIsRC(rc, tpm2.TPMRCAuthType) {
		t.Fatalf("NV_ChangeAuth with password rc=0x%x, want TPM_RC_AUTH_TYPE", rc)
	}
	if data, err := changeAuthReadNV(t, s, named, oldAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("old auth after password refusal: %v", err)
	}

	// A policy with the wrong command digest fails without changing the auth.
	wrongPS := changeAuthPolicySession(t, tr, tpm2.TPMCCGetRandom)
	rc, _ = changeAuthRawNV(t, tr, idx, []byte("nv-wrong-policy"), &wrongPS, nil)
	if rc == 0 {
		t.Fatal("NV_ChangeAuth accepted a policy with the wrong digest")
	}
	if data, err := changeAuthReadNV(t, s, named, oldAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("old auth after wrong policy: %v", err)
	}

	// Oversize newAuth fails with TPM_RC_SIZE parameter 1 before replacing auth.
	badPS := changeAuthPolicySession(t, tr, tpm2.TPMCCNVChangeAuth)
	rc, _ = changeAuthRawNV(t, tr, idx, bytes.Repeat([]byte{0x7f}, 33), &badPS, nil)
	if want := uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8); rc != want {
		t.Fatalf("NV_ChangeAuth oversize auth rc=0x%x, want 0x%x", rc, want)
	}
	if data, err := changeAuthReadNV(t, s, named, oldAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("old auth after oversize refusal: %v", err)
	}

	ps := changeAuthPolicySession(t, tr, tpm2.TPMCCNVChangeAuth)
	rc, _ = changeAuthRawNV(t, tr, idx, newAuth, &ps, nil)
	if rc != 0 {
		t.Fatalf("NV_ChangeAuth rc=0x%x, want success", rc)
	}
	if _, err := changeAuthReadNV(t, s, named, oldAuth, uint16(len(initial))); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("NV_Read with old auth after change: %v, want TPM_RC_BAD_AUTH", err)
	}
	if data, err := changeAuthReadNV(t, s, named, newAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("NV_Read with new auth: %v", err)
	}

	// The changed authValue survives a power cycle and a saved state image.
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if data, err := changeAuthReadNV(t, s, named, newAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("NV_Read with new auth after Restart: %v", err)
	}
	if _, err := changeAuthReadNV(t, s, named, oldAuth, uint16(len(initial))); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("NV_Read with old auth after Restart: %v, want TPM_RC_BAD_AUTH", err)
	}
	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	restored, err := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(tpmsim.WithState(img)).Open()
	if err != nil {
		t.Fatalf("Open restored state: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	if data, err := changeAuthReadNV(t, restored, named, newAuth, uint16(len(initial))); err != nil || !bytes.Equal(data, initial) {
		t.Fatalf("NV_Read with new auth after state restore: %v", err)
	}
	if _, err := changeAuthReadNV(t, restored, named, oldAuth, uint16(len(initial))); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("NV_Read with old auth after state restore: %v, want TPM_RC_BAD_AUTH", err)
	}
}
