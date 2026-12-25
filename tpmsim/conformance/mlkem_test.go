package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func kemDevice(t *testing.T, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	d, err := tpmsim.NewBuilder().WithMLKEM().Trace(100).With(opts...).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func kemPrimary(t *testing.T, tr transport.TPM, p mlkem768.Public) *tpm2.CreatePrimaryResponse {
	t.Helper()
	k, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: p.TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	created := sha512.Sum384(k.CreationData.Bytes())
	if !bytes.Equal(k.CreationHash.Buffer, created[:]) {
		t.Fatal("creation hash did not use NameAlg")
	}
	h := sha512.Sum384(k.OutPublic.Bytes())
	if !bytes.Equal(k.Name.Buffer, append([]byte{0, 12}, h[:]...)) {
		t.Fatal("Name does not cover TPMT_PUBLIC")
	}
	return k
}

func kemRC(t *testing.T, err error, want tpm2.TPMRC) {
	t.Helper()
	var rc tpm2.TPMRC
	if !errors.As(err, &rc) || rc != want {
		t.Fatalf("got %v (%#x), want %#x", err, uint32(rc), uint32(want))
	}
}

func TestMLKEMEncapsulate(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	host, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	// Construct TPMT_PUBLIC independently of the simulator's structures.
	raw := []byte{0, 0xa0, 0, 0xc, 0, 2, 0, 0x40, 0, 0, 0, 0x10, 0, 2, 4, 0xa0}
	raw = append(raw, host.EncapsulationKey().Bytes()...)
	out, err := (tpm2.LoadExternal{InPublic: tpm2.BytesAs2B[tpm2.TPMTPublic](raw), Hierarchy: tpm2.TPMRHNull}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: out.ObjectHandle, Name: out.Name}
	for _, session := range []tpm2.Session{nil, tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptOut))} {
		secret, ct, err := mlkem768.Encapsulate(tr, key, session)
		if err != nil {
			t.Fatal(err)
		}
		got, err := host.Decapsulate(ct)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatal("external recipient mismatch", err)
		}
		_, err = mlkem768.Decapsulate(tr, key, nil, ct)
		kemRC(t, err, 0x182)
	}
}

func TestMLKEMDecapsulate(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	k := kemPrimary(t, tr, mlkem768.Template())
	key := tpm2.NamedHandle{Handle: k.ObjectHandle, Name: k.Name}
	raw := k.OutPublic.Bytes()
	if len(raw) != 16+mlkem.EncapsulationKeySize768 {
		t.Fatalf("public length %d", len(raw))
	}
	peer, err := mlkem.NewEncapsulationKey768(raw[16:])
	if err != nil {
		t.Fatal(err)
	}
	secret, ct := peer.Encapsulate()
	_, err = mlkem768.Decapsulate(tr, key, nil, ct[:100])
	kemRC(t, err, 0x1d5)
	_, err = mlkem768.Decapsulate(tr, key, tpm2.PasswordAuth([]byte("wrong")), ct)
	kemRC(t, err, 0x98e)
	for _, session := range []tpm2.Session{nil, tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))} {
		got, err := mlkem768.Decapsulate(tr, key, session, ct)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatal("decapsulation mismatch", err)
		}
	}
	snap, page, err := d.Capture(100)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal([]any{snap, page})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{ct, secret, []byte("wrong")} {
		encoded, _ := json.Marshal(value)
		if bytes.Contains(data, encoded) {
			t.Fatal("trace exposed a private parameter")
		}
	}
}

func TestMLKEMCredential(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	ek := kemPrimary(t, tr, mlkem768.EKTemplate())
	ak := createPrimary(t, tr, tpm2.TPMRHOwner, akTemplate(tpm2.TPMAlgECC))
	key := tpm2.NamedHandle{Handle: ek.ObjectHandle, Name: ek.Name}
	_, ct, err := mlkem768.Encapsulate(tr, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mlkem768.Decapsulate(tr, key, nil, ct)
	kemRC(t, err, 0x182)
	challenge := []byte("synthetic challenge")
	activate := func(blob, enc []byte) error {
		rsp, err := (tpm2.ActivateCredential{
			ActivateHandle: tpm2.AuthHandle{Handle: ak.ObjectHandle, Name: ak.Name, Auth: tpm2.PasswordAuth(nil)},
			KeyHandle:      tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: tpm2.Policy(tpm2.TPMAlgSHA384, 32, mlkem768.EKPolicy(tpm2.PasswordAuth(nil)))},
			CredentialBlob: tpm2.TPM2BIDObject{Buffer: blob}, Secret: tpm2.TPM2BEncryptedSecret{Buffer: enc},
		}).Execute(tr)
		if err == nil && !bytes.Equal(challenge, rsp.CertInfo.Buffer) {
			t.Fatal("credential mismatch")
		}
		return err
	}
	pub, err := mlkem768.Parse(ek.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := pub.LabeledKey()
	if err != nil {
		t.Fatal(err)
	}
	blob, enc, err := tpm2.CreateCredential(nil, issuer, ak.Name.Buffer, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := activate(blob, enc); err != nil {
		t.Fatal(err)
	}
	made, err := (tpm2.MakeCredential{Handle: ek.ObjectHandle, Credential: tpm2.TPM2BDigest{Buffer: challenge}, ObjectName: ak.Name}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := activate(made.CredentialBlob.Buffer, made.Secret.Buffer); err != nil {
		t.Fatal(err)
	}
	wrong, enc, err := tpm2.CreateCredential(nil, issuer, ek.Name.Buffer, challenge)
	if err != nil {
		t.Fatal(err)
	}
	kemRC(t, activate(wrong, enc), 0x1df)
	quoteStatement(t, tr, ak, []byte("fresh quote after ML-KEM activation"))
}

func TestMLKEMBuilder(t *testing.T) {
	for _, on := range []bool{false, true} {
		b := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands())
		if on {
			b.WithMLKEM()
		}
		d, err := b.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		tr := d.Transport()
		r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapCommands, PropertyCount: 256}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		list, err := r.CapabilityData.Data.Command()
		if err != nil {
			t.Fatal(err)
		}
		count := 98
		if on {
			count = 100
			if got := tpmPropertyValue(t, d, 0x131); got != 2 {
				t.Fatalf("TPM_PT_ML_PARAMETER_SETS = %#x", got)
			}
		}
		if len(list.CommandAttributes) != count {
			t.Fatal(len(list.CommandAttributes))
		}
		a, err := (tpm2.GetCapability{Capability: tpm2.TPMCapAlgs, Property: 0xa0, PropertyCount: 1}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		algs, err := a.CapabilityData.Data.Algorithms()
		if err != nil {
			t.Fatal(err)
		}
		if (len(algs.AlgProperties) == 1) != on {
			t.Fatal("wrong ML-KEM discovery")
		}
		check := []byte{0x80, 1, 0, 0, 0, 16, 0, 0, 1, 0x8a, 0, 0xa0, 0, 0x10, 0, 2}
		resp, err := tr.Send(check)
		if err != nil {
			t.Fatal(err)
		}
		if (binary.BigEndian.Uint32(resp[6:]) == 0) != on {
			t.Fatalf("TestParms %x", resp)
		}
		if !on {
			_, err = (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mlkem768.Template().TPM2B()}).Execute(tr)
			kemRC(t, err, 0x2c4)
			image, err := d.State()
			if err != nil {
				t.Fatal(err)
			}
			_, err = tpmsim.NewBuilder().WithMLKEM().With(tpmsim.WithState(image)).Open()
			if !errors.Is(err, tpmsim.ErrState) {
				t.Fatal("accepted classical image", err)
			}
			_, _, err = mlkem768.Encapsulate(tr, tpm2.NamedHandle{}, nil)
			kemRC(t, err, tpm2.TPMRCCommandCode)
		}
	}
}

func TestMLKEMLifecycle(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	ph := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	child, err := (tpm2.Create{ParentHandle: ph, InPublic: mlkem768.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	load := tpm2.Load{ParentHandle: ph, InPublic: child.OutPublic, InPrivate: child.OutPrivate}
	loaded, err := load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: loaded.ObjectHandle, Name: loaded.Name}
	secret, ct, err := mlkem768.Encapsulate(tr, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(tr transport.TPM, k tpm2.NamedHandle, pw []byte) {
		t.Helper()
		got, err := mlkem768.Decapsulate(tr, k, tpm2.PasswordAuth(pw), ct)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatal("key identity lost", err)
		}
	}
	saved, err := (tpm2.ContextSave{SaveHandle: key.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	check(tr, tpm2.NamedHandle{Handle: restored.LoadedHandle, Name: loaded.Name}, nil)
	if _, err := (tpm2.FlushContext{FlushHandle: restored.LoadedHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	pw := []byte("replacement")
	rotated, err := (tpm2.ObjectChangeAuth{ObjectHandle: key, ParentHandle: ph, NewAuth: tpm2.TPM2BAuth{Buffer: pw}}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	check(tr, key, nil)
	load.InPrivate = rotated.OutPrivate
	loaded, err = load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key.Handle = loaded.ObjectHandle
	check(tr, key, pw)
	const persistent = tpm2.TPMHandle(0x81000011)
	if _, err := (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: key, PersistentHandle: persistent}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	image, err := d.State()
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).With(tpmsim.WithState(image)).Open()
	if !errors.Is(err, tpmsim.ErrState) {
		t.Fatal("accepted incompatible device image", err)
	}
	re := kemDevice(t, tpmsim.WithState(image))
	key.Handle = persistent
	check(re.Transport(), key, pw)
	rp, err := (tpm2.ReadPublic{ObjectHandle: key}).Execute(re.Transport())
	if err != nil || !bytes.Equal(rp.OutPublic.Bytes(), child.OutPublic.Bytes()) || !bytes.Equal(rp.Name.Buffer, key.Name.Buffer) {
		t.Fatal("ReadPublic identity changed", err)
	}
}

func TestMLKEMSessionSalt(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	ek := kemPrimary(t, tr, mlkem768.EKTemplate())
	k := kemPrimary(t, tr, mlkem768.Template())
	// Independent client calculation for Part 1 §47.4, equation 67.
	raw := ek.OutPublic.Bytes()
	pk := raw[len(raw)-mlkem.EncapsulationKeySize768:]
	peer, err := mlkem.NewEncapsulationKey768(pk)
	if err != nil {
		t.Fatal(err)
	}
	z, ct := peer.Encapsulate()
	salt := tpm2.KDFa(crypto.SHA384, z, "SECRET", ct, pk, 384)
	nc := bytes.Repeat([]byte{0x41}, 32)
	start, err := (tpm2.StartAuthSession{
		TPMKey: ek.ObjectHandle, Bind: tpm2.TPMRHNull, NonceCaller: tpm2.TPM2BNonce{Buffer: nc},
		EncryptedSalt: tpm2.TPM2BEncryptedSecret{Buffer: ct}, SessionType: tpm2.TPMSEHMAC,
		Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	sk := tpm2.KDFa(crypto.SHA256, salt, "ATH", start.NonceTPM.Buffer, nc, 256)
	nonce := bytes.Repeat([]byte{0x42}, 32)
	// A single authorized operation proves that the TPM used the same salt.
	name := tpm2.NamedHandle{Handle: k.ObjectHandle, Name: k.Name}
	want, ciphertext, err := mlkem768.Encapsulate(tr, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	params := tpm2.Marshal(tpm2.TPM2BData{Buffer: ciphertext})
	code := binary.BigEndian.AppendUint32(nil, uint32(mlkem768.CCDecapsulate))
	cp := sha256.Sum256(bytes.Join([][]byte{code, k.Name.Buffer, params}, nil))
	mac := hmac.New(sha256.New, sk)
	mac.Write(cp[:])
	mac.Write(nonce)
	mac.Write(start.NonceTPM.Buffer)
	mac.Write([]byte{0})
	auth := tpm2.Marshal(tpm2.TPMSAuthCommand{Handle: start.SessionHandle, Nonce: tpm2.TPM2BNonce{Buffer: nonce}, Authorization: tpm2.TPM2BData{Buffer: mac.Sum(nil)}})
	cmd := append([]byte{0x80, 2, 0, 0, 0, 0}, code...)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(k.ObjectHandle))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(auth)))
	cmd = append(cmd, auth...)
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:], uint32(len(cmd)))
	resp, err := tr.Send(cmd)
	if err != nil || len(resp) < 48 || binary.BigEndian.Uint32(resp[6:]) != 0 || !bytes.Equal(resp[16:48], want) {
		t.Fatal("salted authorization failed", err)
	}
	rsp, err := tpm2.Unmarshal[tpm2.TPMSAuthResponse](resp[48:])
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256(bytes.Join([][]byte{{0, 0, 0, 0}, code, resp[14:48]}, nil))
	mac.Reset()
	mac.Write(rp[:])
	mac.Write(rsp.Nonce.Buffer)
	mac.Write(nonce)
	mac.Write([]byte{0})
	if !hmac.Equal(mac.Sum(nil), rsp.Authorization.Buffer) {
		t.Fatal("salted response authentication failed")
	}
}

func TestMLKEMAttributes(t *testing.T) {
	d := kemDevice(t)
	tr := d.Transport()
	for _, tc := range []struct {
		change func(*tpm2.TPMAObject)
		rc     tpm2.TPMRC
	}{
		{func(a *tpm2.TPMAObject) { a.FixedTPM = false }, 0x2c2},
		{func(a *tpm2.TPMAObject) { a.FirmwareLimited = true }, 0x2c2},
		{func(a *tpm2.TPMAObject) { a.SetReservedBit(9, true) }, 0x2c2},
		{func(a *tpm2.TPMAObject) { a.SetReservedBit(20, true) }, 0x2e1},
	} {
		template := mlkem768.Template()
		tc.change(&template.ObjectAttributes)
		_, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: template.TPM2B()}).Execute(tr)
		kemRC(t, err, tc.rc)
	}
	primary := kemPrimary(t, tr, mlkem768.Template())
	p, err := mlkem768.Parse(primary.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	p.ObjectAttributes = tpm2.TPMAObject{}
	ext, err := (tpm2.LoadExternal{Hierarchy: tpm2.TPMRHNull, InPublic: p.TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	secret, ct, err := mlkem768.Encapsulate(tr, tpm2.NamedHandle{Handle: ext.ObjectHandle, Name: ext.Name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mlkem768.Decapsulate(tr, tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}, nil, ct)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("public-only exchange", err)
	}
}
