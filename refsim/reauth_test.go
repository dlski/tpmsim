package refsim

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// ObjectChangeAuth returns a new private blob. The loaded instance and
// the reloaded one have the same public identity but distinct credentials.
func TestSealedObjectReauthorization(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			parent := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
			old, next := []byte("original"), []byte("replacement")
			data := []byte("synthetic application data")
			public := tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true}}
			created, err := (tpm2.Create{
				ParentHandle: parent, InPublic: tpm2.New2B(public),
				InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
					UserAuth: tpm2.TPM2BAuth{Buffer: old}, Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data}),
				}},
			}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			load := tpm2.Load{ParentHandle: parent, InPublic: created.OutPublic, InPrivate: created.OutPrivate}
			first, err := load.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := (tpm2.ObjectChangeAuth{
				ObjectHandle: tpm2.AuthHandle{Handle: first.ObjectHandle, Name: first.Name, Auth: tpm2.PasswordAuth(old)},
				ParentHandle: parent, NewAuth: tpm2.TPM2BAuth{Buffer: next},
			}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			load.InPrivate = changed.OutPrivate
			second, err := load.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.Name.Buffer, second.Name.Buffer) || first.ObjectHandle == second.ObjectHandle {
				t.Fatal("expected independent instances with the same Name")
			}
			check := func(obj *tpm2.LoadResponse, password []byte, want error) {
				t.Helper()
				rsp, err := (tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: obj.ObjectHandle, Name: obj.Name, Auth: tpm2.PasswordAuth(password)}}).Execute(tr)
				if !errors.Is(err, want) {
					t.Fatalf("Unseal(%#x): %v, want %v", obj.ObjectHandle, err, want)
				}
				if err == nil && !bytes.Equal(rsp.OutData.Buffer, data) {
					t.Fatal("sealed contents changed")
				}
			}
			check(first, next, tpm2.TPMRCBadAuth)
			check(first, old, nil)
			check(second, old, tpm2.TPMRCBadAuth)
			check(second, next, nil)
		})
	}
}

// A sealed application value needs endorsement authorization and the
// measured boot state. Extending PCR 7 invalidates the prepared session.
func TestMeasuredUnseal(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			parent := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
			secret := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement}
			initial := sha256.Sum256(make([]byte, 32))
			pcr := tpm2.PolicyPCR{
				Pcrs:      tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x80, 0, 0}}}},
				PcrDigest: tpm2.TPM2BDigest{Buffer: initial[:]},
			}
			calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
			if err != nil {
				t.Fatal(err)
			}
			if err := secret.Update(calc); err != nil {
				t.Fatal(err)
			}
			if err := pcr.Update(calc); err != nil {
				t.Fatal(err)
			}

			payload := []byte("synthetic application value")
			pub := tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, NoDA: true},
				AuthPolicy:       tpm2.TPM2BDigest{Buffer: calc.Hash().Digest}}
			sealed, err := (tpm2.Create{
				ParentHandle: parent, InPublic: tpm2.New2B(pub),
				InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
					Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: payload}),
				}},
			}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			key, err := (tpm2.Load{ParentHandle: parent, InPublic: sealed.OutPublic, InPrivate: sealed.OutPrivate}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			sess, closeSess, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
			if err != nil {
				t.Fatal(err)
			}
			defer closeSess()
			secret.PolicySession = sess.Handle()
			pcr.PolicySession = sess.Handle()
			unseal := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: key.ObjectHandle, Name: key.Name, Auth: sess}}
			prepare := func() {
				t.Helper()
				if _, err := secret.Execute(tr); err != nil {
					t.Fatal(err)
				}
				if _, err := pcr.Execute(tr); err != nil {
					t.Fatal(err)
				}
				if got := readPolicyStateDigest(t, tr, sess.Handle()); !bytes.Equal(got[:], calc.Hash().Digest) {
					t.Fatalf("measured policy %x", got)
				}
			}
			prepare()
			r, err := unseal.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(r.OutData.Buffer, payload) {
				t.Fatal("unsealed value differs")
			}
			prepare()
			extendPCR(t, tr, 7, sha256.Sum256([]byte("next boot measurement")))
			if _, err := unseal.Execute(tr); !errors.Is(err, tpm2.TPMRCPCRChanged) {
				t.Fatalf("stale policy: %v", err)
			}
		})
	}
}
