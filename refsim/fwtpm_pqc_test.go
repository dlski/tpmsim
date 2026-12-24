package refsim

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

func (e *pqcEngine) exchange(t *testing.T, recipient *pqcEngine) {
	kem, _ := recipient.primary(t, tpm2.TPMRHEndorsement, mlkem768.Template().TPM2B(), []byte{0, 0xa0, 0, 0x10, 0, 2})
	defer flushPeerKey(t, recipient, kem.Handle)
	pub, err := (tpm2.ReadPublic{ObjectHandle: kem.Handle}).Execute(recipient.tr)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := (tpm2.LoadExternal{InPublic: pub.OutPublic, Hierarchy: tpm2.TPMRHNull}).Execute(e.tr)
	if err != nil {
		t.Fatal("LoadExternal", err)
	}
	defer flushPeerKey(t, e, loaded.ObjectHandle)
	if !bytes.Equal(loaded.Name.Buffer, pub.Name.Buffer) {
		t.Fatal("recipient Name changed")
	}
	key := tpm2.NamedHandle{Handle: loaded.ObjectHandle, Name: loaded.Name}
	secret, ct, err := mlkem768.Encapsulate(e.tr, key, nil)
	if err != nil {
		t.Fatal("Encapsulate", err)
	}
	got, err := mlkem768.Decapsulate(recipient.tr, kem, nil, ct)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("Decapsulate mismatch", err)
	}
}

func flushPeerKey(t *testing.T, e *pqcEngine, handle tpm2.TPMHandle) {
	t.Helper()
	if _, err := (tpm2.FlushContext{FlushHandle: handle}).Execute(e.tr); err != nil {
		t.Error("FlushContext", err)
	}
}

func (e *pqcEngine) credential(t *testing.T) {
	_, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(0x01c00062)}).Execute(e.tr)
	e.expect(t, "H-27 cert NV_ReadPublic", peerRC(t, err), 0, 0x18b)
	pub, err := (tpm2.ReadPublic{ObjectHandle: e.ek.Handle}).Execute(e.tr)
	if err != nil {
		t.Fatal(err)
	}
	p, err := mlkem768.Parse(pub.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := p.LabeledKey()
	if err != nil {
		t.Fatal(err)
	}
	_, ct, err := mlkem768.Encapsulate(e.tr, e.ek, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mlkem768.Decapsulate(e.tr, e.ek, nil, ct)
	e.expect(t, "restricted Decapsulate", peerRC(t, err), 0x182, 0x82)
	challenge := make([]byte, 32)
	rand.Read(challenge)
	activate := func(name []byte, auth tpm2.Session) error {
		id, enc, err := tpm2.CreateCredential(rand.Reader, issuer, name, challenge)
		if err != nil {
			t.Fatal(err)
		}
		rsp, err := (tpm2.ActivateCredential{
			ActivateHandle: e.ak,
			KeyHandle:      tpm2.AuthHandle{Handle: e.ek.Handle, Name: e.ek.Name, Auth: auth},
			CredentialBlob: tpm2.TPM2BIDObject{Buffer: id},
			Secret:         tpm2.TPM2BEncryptedSecret{Buffer: enc},
		}).Execute(e.tr)
		if err == nil && !bytes.Equal(rsp.CertInfo.Buffer, challenge) {
			t.Fatal("activation challenge mismatch")
		}
		return err
	}
	wrong := activate(e.ek.Name.Buffer, tpm2.PasswordAuth(nil))
	e.expect(t, "activation for wrong Name", peerRC(t, wrong), 0x1df, 0x9f)
	if err := activate(e.ak.Name.Buffer, tpm2.PasswordAuth(nil)); err != nil {
		t.Fatal("activation retry", err)
	}
	policy := tpm2.Policy(tpm2.TPMAlgSHA384, 32, mlkem768.EKPolicy(tpm2.PasswordAuth(nil)))
	if err := activate(e.ak.Name.Buffer, policy); err != nil {
		t.Fatal("H-27 policy activation", err)
	}
}

func (e *pqcEngine) nv(t *testing.T) {
	if e.nvMax < 512 || e.nvMax > 2048 {
		t.Fatal("unexpected NV max")
	}
	// One extra byte separates an in-range buffer refusal from an index overrun.
	data := make([]byte, int(e.nvMax)+1)
	rand.Read(data)
	index := nvAuthNormalizationDefine(t, e.tr, 0x01500100, nil, nil, tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true}, len(data))
	index = nvAuthNormalizationWrite(t, e.tr, index, data[:e.nvMax])
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: index, Offset: uint16(e.nvMax),
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: data[e.nvMax:]},
	}).Execute(e.tr); err != nil {
		t.Fatal(err)
	}
	signer := tpm2.AuthHandle{Handle: e.ak.Handle, Name: e.ak.Name, Auth: tpm2.PasswordAuth(nil)}
	reader := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	for _, tc := range []struct {
		size          uint16
		simRC, wolfRC uint32
	}{
		{512, 0, 0},
		{uint16(e.nvMax), 0x3d5, 0},
		{uint16(e.nvMax) + 1, 0x3c4, 0x3c4},
		{uint16(e.nvMax) + 2, 0x146, 0x146},
		{0, 0, 0},
	} {
		size := tc.size
		nonce := make([]byte, 32)
		rand.Read(nonce)
		raw, sig, err := mldsa65.NVCertify(e.tr, signer, reader, index, nonce, size, 0)
		e.expect(t, fmt.Sprintf("NV_Certify size=%d", size), peerRC(t, err), tc.simRC, tc.wolfRC)
		if err != nil {
			continue
		}
		a := e.verify(t, raw, sig, nonce)
		if size == 0 {
			d, err := a.Attested.NVDigest()
			want := sha512.Sum384(data)
			if err != nil || !bytes.Equal(d.IndexName.Buffer, index.Name.Buffer) || !bytes.Equal(d.NVDigest.Buffer, want[:]) {
				t.Fatal("bad NV digest", err)
			}
		} else {
			nv, err := a.Attested.NV()
			if err != nil || int(size) > len(data) || !bytes.Equal(nv.IndexName.Buffer, index.Name.Buffer) ||
				nv.Offset != 0 || !bytes.Equal(nv.NVContents.Buffer, data[:size]) {
				t.Fatal("bad NV data", err)
			}
		}
	}
}
