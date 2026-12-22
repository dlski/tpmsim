package refsim

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func objectAuthSizeChangeAuth(tr transport.TPM, obj tpm2.NamedHandle, parent tpm2.NamedHandle, oldAuth, newAuth []byte) (*tpm2.ObjectChangeAuthResponse, error) {
	return (tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: obj.Handle, Name: obj.Name, Auth: tpm2.PasswordAuth(oldAuth)},
		ParentHandle: parent,
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}).Execute(tr)
}

func objectAuthSizeSign(t *testing.T, tr transport.TPM, obj tpm2.NamedHandle, auth []byte) error {
	t.Helper()
	h, err := (tpm2.Hash{
		Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("object-auth-size")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: obj.Handle, Name: obj.Name, Auth: tpm2.PasswordAuth(auth)},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr)
	return err
}

func objectAuthSizeUnseal(tr transport.TPM, obj tpm2.NamedHandle, auth []byte) ([]byte, error) {
	rsp, err := (tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{Handle: obj.Handle, Name: obj.Name, Auth: tpm2.PasswordAuth(auth)},
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return rsp.OutData.Buffer, nil
}

func objectAuthSizeFlush(t *testing.T, tr transport.TPM, handle tpm2.TPMHandle) {
	t.Helper()
	if _, err := (tpm2.FlushContext{FlushHandle: handle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(0x%x): %v", uint32(handle), err)
	}
}

func objectAuthSizeLoad(t *testing.T, tr transport.TPM, parent tpm2.NamedHandle, pub tpm2.TPM2BPublic, priv tpm2.TPM2BPrivate) tpm2.NamedHandle {
	t.Helper()
	rsp, err := (tpm2.Load{ParentHandle: parent, InPublic: pub, InPrivate: priv}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}
}

type objectAuthCase struct {
	name            string
	auth, canonical []byte
	want            uint32
}

// The same two bounds apply when creating a primary, creating a child
// and replacing a child's credential. Successful cases use the shorter
// canonical value on a subsequent command.
func TestObjectAuthSize(t *testing.T) {
	const wantSize1 = 0x1d5 // TPM_RC_SIZE, parameter 1
	eccTemplate := akTemplate(tpm2.TPMAlgECC)
	eccTemplate.ObjectAttributes.NoDA = true
	sealedTemplate := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true},
	}
	padded64 := make([]byte, 64)
	padded64[0] = 0x5b
	padded65 := make([]byte, 65)
	padded65[0] = 0x5c
	cases := []objectAuthCase{
		{"32-nonzero", bytes.Repeat([]byte{0x5a}, 32), bytes.Repeat([]byte{0x5a}, 32), 0},
		{"33-nonzero", bytes.Repeat([]byte{0x5a}, 33), nil, wantSize1},
		{"64-trailing-zeros", padded64, []byte{0x5b}, 0},
		{"65-trailing-zeros", padded65, nil, wantSize1},
		{"65-nonzero", bytes.Repeat([]byte{0x5a}, 65), nil, wantSize1},
	}
	data := []byte("synthetic sealed object auth size data")
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			parent := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					testPrimaryAuthSize(t, tr, tc)
					t.Run("signing", func(t *testing.T) { testChildAuthSize(t, tr, parent, eccTemplate, nil, tc) })
					t.Run("sealed", func(t *testing.T) { testChildAuthSize(t, tr, parent, sealedTemplate, data, tc) })
				})
			}
		})
	}
}

func testPrimaryAuthSize(t *testing.T, tr transport.TPM, tc objectAuthCase) {
	t.Helper()
	p, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: tc.auth}}},
	}).Execute(tr)
	if err == nil {
		defer objectAuthSizeFlush(t, tr, p.ObjectHandle)
	}
	if got := protectedPolicyLockoutRC(err); got != tc.want {
		t.Errorf("primary: rc=%#x, want %#x", got, tc.want)
		return
	}
	if err != nil {
		return
	}
	handle := tpm2.AuthHandle{Handle: p.ObjectHandle, Name: p.Name, Auth: tpm2.PasswordAuth(tc.canonical)}
	if _, err := (tpm2.Create{ParentHandle: handle, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr); err != nil {
		t.Errorf("use primary: %v", err)
	}
}

// Exercise creation and rotation on one template at a time. This leaves
// room for the original and the reloaded child on a three-slot device.
func testChildAuthSize(t *testing.T, tr transport.TPM, parent tpm2.NamedHandle, pub tpm2.TPMTPublic, data []byte, tc objectAuthCase) {
	t.Helper()
	create := func(auth []byte) (*tpm2.CreateResponse, error) {
		in := &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: auth}}
		if data != nil {
			in.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data})
		}
		return (tpm2.Create{ParentHandle: parent, InPublic: tpm2.New2B(pub), InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: in}}).Execute(tr)
	}
	use := func(obj tpm2.NamedHandle, auth []byte) {
		t.Helper()
		if data == nil {
			if err := objectAuthSizeSign(t, tr, obj, auth); err != nil {
				t.Fatalf("sign: %v", err)
			}
		} else if got, err := objectAuthSizeUnseal(tr, obj, auth); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("unseal: data=%q, err=%v", got, err)
		}
	}

	child, err := create(tc.auth)
	if got := protectedPolicyLockoutRC(err); got != tc.want {
		t.Errorf("Create rc=%#x, want %#x", got, tc.want)
	} else if err == nil {
		obj := objectAuthSizeLoad(t, tr, parent, child.OutPublic, child.OutPrivate)
		use(obj, tc.canonical)
		objectAuthSizeFlush(t, tr, obj.Handle)
	}

	old := []byte("original")
	original, err := create(old)
	if err != nil {
		t.Fatal(err)
	}
	loaded := objectAuthSizeLoad(t, tr, parent, original.OutPublic, original.OutPrivate)
	defer objectAuthSizeFlush(t, tr, loaded.Handle)
	changed, err := objectAuthSizeChangeAuth(tr, loaded, parent, old, tc.auth)
	if got := protectedPolicyLockoutRC(err); got != tc.want {
		t.Fatalf("ObjectChangeAuth rc=%#x, want %#x", got, tc.want)
	}
	use(loaded, old)
	if err == nil {
		reloaded := objectAuthSizeLoad(t, tr, parent, original.OutPublic, changed.OutPrivate)
		defer objectAuthSizeFlush(t, tr, reloaded.Handle)
		use(reloaded, tc.canonical)
	}
}
