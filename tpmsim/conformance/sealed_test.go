package conformance_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func TestSealedObjectRoundTrip(t *testing.T) {
	b := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Trace(32)
	s, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()
	secret := []byte("sealed test contents")
	password := []byte("fixture password")
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	storage := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	pub := tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true}}
	in := tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
		UserAuth: tpm2.TPM2BAuth{Buffer: password}, Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: secret}),
	}}
	rsp, err := (tpm2.Create{ParentHandle: storage, InPublic: tpm2.New2B(pub), InSensitive: in}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	load := tpm2.Load{ParentHandle: storage, InPrivate: rsp.OutPrivate, InPublic: rsp.OutPublic}
	reject := func(bad tpm2.Load) {
		t.Helper()
		if _, err := bad.Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
			t.Fatalf("Load of altered object: %v", err)
		}
	}
	bad := load
	bad.InPrivate.Buffer = bytes.Clone(bad.InPrivate.Buffer)
	bad.InPrivate.Buffer[len(bad.InPrivate.Buffer)-1] ^= 1
	reject(bad)
	actual, err := rsp.OutPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	modified := *actual
	modified.AuthPolicy.Buffer = bytes.Repeat([]byte{7}, 32)
	bad = load
	bad.InPublic = tpm2.New2B(modified)
	reject(bad)
	other := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	bad = load
	bad.ParentHandle = tpm2.NamedHandle{Handle: other.ObjectHandle, Name: other.Name}
	reject(bad)
	obj, err := load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	read := func(pw []byte) (*tpm2.UnsealResponse, error) {
		return (tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: obj.ObjectHandle, Name: obj.Name, Auth: tpm2.PasswordAuth(pw)}}).Execute(tr)
	}
	if _, err := read(nil); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("empty password: %v", err)
	}
	got, err := read(password)
	if err != nil || !bytes.Equal(got.OutData.Buffer, secret) {
		t.Fatalf("authorized read failed: %v", err)
	}
	snapshot, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	view, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range [][]byte{view, rsp.OutPrivate.Buffer} {
		if bytes.Contains(output, secret) || bytes.Contains(output, password) {
			t.Fatal("sensitive data in public output")
		}
	}
}
