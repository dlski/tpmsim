package conformance_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func dsaDevice(t *testing.T, kem bool, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().WithMLDSA().Trace(100).With(opts...)
	if kem {
		b.WithMLKEM()
	}
	d, err := b.Profile(tpmsim.DefaultProfile()).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func dsaPrimary(t *testing.T, tr transport.TPM) (tpm2.NamedHandle, mldsa65.Public) {
	t.Helper()
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	name := sha512.Sum384(ak.OutPublic.Bytes())
	creation := sha512.Sum384(ak.CreationData.Bytes())
	if !bytes.Equal(ak.Name.Buffer, append([]byte{0, 12}, name[:]...)) || !bytes.Equal(ak.CreationHash.Buffer, creation[:]) {
		t.Fatal("primary name or creation hash mismatch")
	}
	return tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}, pub
}

func dsaQuote(t *testing.T, tr transport.TPM, key tpm2.NamedHandle, pub mldsa65.Public, session tpm2.Session) []byte {
	t.Helper()
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{128, 0, 0}}}}
	pcr, err := (tpm2.PCRRead{PCRSelectionIn: selection}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	read, err := (tpm2.ReadPublic{ObjectHandle: key.Handle}).Execute(tr)
	if err != nil || !bytes.Equal(read.Name.Buffer, key.Name.Buffer) {
		t.Fatal("key identity lost", err)
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	raw, sig, err := mldsa65.Quote(tr, key, session, nonce, selection)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.Unique)
	if err != nil || mldsa.Verify(pk, raw, sig, nil) != nil || len(sig) != 3309 {
		t.Fatal("invalid ML-DSA-65 signature", err)
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil || !bytes.Equal(tpm2.Marshal(*a), raw) || !bytes.Equal(a.QualifiedSigner.Buffer, read.QualifiedName.Buffer) || !bytes.Equal(a.ExtraData.Buffer, nonce) {
		t.Fatal("wrong statement", err)
	}
	q, err := a.Attested.Quote()
	want := sha512.Sum384(pcr.PCRValues.Digests[0].Buffer)
	if err != nil || !bytes.Equal(q.PCRDigest.Buffer, want[:]) || !bytes.Equal(tpm2.Marshal(q.PCRSelect), tpm2.Marshal(selection)) {
		t.Fatal("wrong selection or digest", err)
	}
	raw[0] ^= 1
	if pub.Verify(raw, sig) == nil {
		t.Fatal("accepted changed attestation")
	}
	return q.PCRDigest.Buffer
}

func dsaActivate(t *testing.T, d *tpmsim.TPM, key tpm2.NamedHandle, kem bool) {
	t.Helper()
	tr := d.Transport()
	challenge := make([]byte, 32)
	rand.Read(challenge)
	if !kem {
		ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.ECCEKTemplate)
		defer (tpm2.FlushContext{FlushHandle: ek.ObjectHandle}).Execute(tr)
		p, err := ek.OutPublic.Contents()
		if err != nil {
			t.Fatal(err)
		}
		id, enc, err := tpmsim.MakeCredential(p, key.Name, challenge, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		got, err := activateErr(tr, key, ek, id, enc)
		if err != nil || !bytes.Equal(got, challenge) {
			t.Fatal("ECC activation", err)
		}
		return
	}
	ek := kemPrimary(t, tr, mlkem768.EKTemplate())
	defer (tpm2.FlushContext{FlushHandle: ek.ObjectHandle}).Execute(tr)
	p, err := mlkem768.Parse(ek.OutPublic)
	cert := readH27(t, tr)
	if err != nil || cert.CheckSignatureFrom(d.EKCA().Cert) != nil || !p.MatchesCertificate(cert) {
		t.Fatal("wrong H-27 credential", err)
	}
	recipient, err := p.LabeledKey()
	if err != nil {
		t.Fatal(err)
	}
	id, enc, err := tpm2.CreateCredential(rand.Reader, recipient, key.Name.Buffer, challenge)
	if err != nil {
		t.Fatal(err)
	}
	activate := func(auth tpm2.Session) (*tpm2.ActivateCredentialResponse, error) {
		return (tpm2.ActivateCredential{ActivateHandle: key, KeyHandle: tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: auth},
			CredentialBlob: tpm2.TPM2BIDObject{Buffer: id}, Secret: tpm2.TPM2BEncryptedSecret{Buffer: enc}}).Execute(tr)
	}
	// H-27 also permits userWithAuth. An unsatisfied policy must fail separately.
	_, err = activate(tpm2.Policy(tpm2.TPMAlgSHA384, 32, func(transport.TPM, tpm2.TPMISHPolicy, tpm2.TPM2BNonce) error { return nil }))
	kemRC(t, err, 0xa9d)
	rsp, err := activate(tpm2.Policy(tpm2.TPMAlgSHA384, 32, mlkem768.EKPolicy(tpm2.PasswordAuth(nil))))
	if err != nil || !bytes.Equal(challenge, rsp.CertInfo.Buffer) {
		t.Fatal("H-27 activation", err)
	}
}

func TestMLDSAEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kem      bool
		sets     uint32
		commands uint32
	}{{"ECC", false, 16, 98}, {"H27", true, 18, 100}} {
		t.Run(tc.name, func(t *testing.T) {
			d := dsaDevice(t, tc.kem)
			tr := d.Transport()
			if tpmPropertyValue(t, d, 0x131) != tc.sets || tpmPropertyValue(t, d, 0x129) != tc.commands || (d.EKCertificate(tpmsim.EKMLKEM768) != nil) != tc.kem {
				t.Fatal("family selection leaked into another capability")
			}
			key, pub := dsaPrimary(t, tr)
			snap, err := d.Snapshot()
			if err != nil || !snap.Instance.Profile.MLDSA || snap.Instance.Profile.MLKEM != tc.kem || len(snap.Startup.Objects) != 1 || snap.Startup.Objects[0].Public.Scheme != 0xa1 || snap.Startup.Objects[0].Public.PublicKeyBytes != 1952 {
				t.Fatal("wrong public projection", err)
			}
			dsaActivate(t, d, key, tc.kem)
			digest := dsaQuote(t, tr, key, pub, tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut)))
			_, err = (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(7), Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{1}, 32)}}}}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(digest, dsaQuote(t, tr, key, pub, nil)) {
				t.Fatal("PCR extension not visible")
			}
			const handle = tpm2.TPMHandle(0x81000011)
			if _, err := (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: key, PersistentHandle: handle}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			state, err := d.State()
			if err != nil {
				t.Fatal(err)
			}
			if err = d.Close(); err != nil {
				t.Fatal(err)
			}
			other := tpmsim.NewBuilder().WithMLDSA()
			if !tc.kem {
				other.WithMLKEM()
			}
			if _, err := other.With(tpmsim.WithState(state)).Open(); !errors.Is(err, tpmsim.ErrState) {
				t.Fatal("accepted mismatched families", err)
			}
			reopened := dsaDevice(t, tc.kem, tpmsim.WithState(state))
			if _, err := (tpm2.ReadPublic{ObjectHandle: key.Handle}).Execute(reopened.Transport()); err == nil {
				t.Fatal("stale handle")
			}
			key.Handle = handle
			dsaActivate(t, reopened, key, tc.kem)
			dsaQuote(t, transport.FromReadWriter(reopened.RW()), key, pub, nil)
		})
	}
}

func TestMLDSAChildLifecycle(t *testing.T) {
	d := dsaDevice(t, false)
	tr := d.Transport()
	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	parent := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
	child, err := (tpm2.Create{ParentHandle: parent, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa65.Parse(child.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	load := tpm2.Load{ParentHandle: parent, InPublic: child.OutPublic, InPrivate: child.OutPrivate}
	changed := pub
	changed.Unique = bytes.Clone(pub.Unique)
	changed.Unique[10] ^= 1
	bad := load
	bad.InPublic = changed.TPM2B()
	_, err = bad.Execute(tr)
	kemRC(t, err, 0x1df)
	obj, err := load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: obj.ObjectHandle, Name: obj.Name}
	saved, err := (tpm2.ContextSave{SaveHandle: key.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	dsaQuote(t, tr, tpm2.NamedHandle{Handle: restored.LoadedHandle, Name: key.Name}, pub, nil)
	if _, err := (tpm2.FlushContext{FlushHandle: restored.LoadedHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	auth := []byte("synthetic-rotation-marker")
	rotated, err := (tpm2.ObjectChangeAuth{ObjectHandle: key, ParentHandle: parent, NewAuth: tpm2.TPM2BAuth{Buffer: auth}}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	dsaQuote(t, tr, key, pub, nil)
	load.InPrivate = rotated.OutPrivate
	updated, err := load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key.Handle = updated.ObjectHandle
	_, _, err = mldsa65.Quote(tr, key, nil, nil, tpm2.TPMLPCRSelection{})
	if err == nil {
		t.Fatal("old authorization accepted")
	}
	dsaQuote(t, tr, key, pub, tpm2.PasswordAuth(auth))
	snap, err := d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	page, err := d.TraceAfter(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := json.Marshal([]any{snap, page})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{auth, rotated.OutPrivate.Buffer} {
		encoded, _ := json.Marshal(value)
		if bytes.Contains(exported, encoded) || bytes.Contains(exported, value) {
			t.Fatal("private inputs appeared in traces")
		}
	}
}

func TestMLDSACapabilityAndSeed(t *testing.T) {
	seed := tpmsim.WithSeed([]byte("repeatable ML-DSA profile"))
	for _, kem := range []bool{false, true} {
		d := dsaDevice(t, kem, seed)
		k, _ := dsaPrimary(t, d.Transport())
		b := tpmsim.NewBuilder().With(seed)
		if kem {
			b.WithMLKEM()
		}
		other, err := b.WithMLDSA().WithMLDSA().Open()
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		again, _ := dsaPrimary(t, other.Transport())
		if !bytes.Equal(k.Name.Buffer, again.Name.Buffer) {
			t.Fatal("builder order changed key identity")
		}
		r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapAlgs, Property: 0xa0, PropertyCount: 8}).Execute(other.Transport())
		if err != nil {
			t.Fatal(err)
		}
		list, err := r.CapabilityData.Data.Algorithms()
		if err != nil {
			t.Fatal(err)
		}
		algs := list.AlgProperties
		want := 1
		if kem {
			want = 2
		}
		if len(algs) != want || algs[want-1].Alg != mldsa65.Algorithm || (kem && algs[0].Alg != mlkem768.Algorithm) {
			t.Fatal("algorithm discovery", algs)
		}
	}
	d := kemDevice(t, seed)
	_, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(d.Transport())
	kemRC(t, err, 0x2c4)
	kemPrimary(t, d.Transport(), mlkem768.EKTemplate())
}
