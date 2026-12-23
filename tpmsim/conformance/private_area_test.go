package conformance_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func TestPrivateAreaWrappedEnvelope(t *testing.T) {
	profiles := []struct {
		name    string
		profile tpmsim.Profile
	}{
		{"enrollment", tpmsim.DefaultProfile()},
		{"platform", tpmsim.DefaultProfile().WithPlatformCommands()},
	}
	algs := []struct {
		name string
		alg  tpm2.TPMAlgID
		kind string
	}{
		{"rsa", tpm2.TPMAlgRSA, "RSA-2048"},
		{"ecc", tpm2.TPMAlgECC, "P-256"},
	}
	for _, prof := range profiles {
		for _, algo := range algs {
			t.Run(prof.name+"/"+algo.name, func(t *testing.T) {
				seed := []byte("private-area-" + prof.name + "-" + algo.name)
				s, err := tpmsim.NewBuilder().Profile(prof.profile).With(tpmsim.WithSeed(seed)).Open()
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				tr := s.Transport()
				password := []byte("private-area-password")

				parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
				parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
				child := signTemplate(algo.alg)
				cr, err := (tpm2.Create{
					ParentHandle: parentNamed,
					InPublic:     tpm2.New2B(child),
					InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
						UserAuth: tpm2.TPM2BAuth{Buffer: password},
					}},
				}).Execute(tr)
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				blob := append([]byte(nil), cr.OutPrivate.Buffer...)
				if bytes.HasPrefix(blob, []byte("TSIMPRIV")) {
					t.Fatal("new private area uses the readable legacy codec")
				}
				if bytes.Contains(blob, password) {
					t.Fatal("private area leaks the authorization value")
				}
				expected, err := tpmsim.DeriveKey(seed, "tpmsim/object/2", algo.kind)
				if err != nil {
					t.Fatalf("DeriveKey: %v", err)
				}
				der, err := x509.MarshalPKCS8PrivateKey(expected)
				if err != nil {
					t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
				}
				if bytes.Contains(blob, der) {
					t.Fatal("private area leaks readable PKCS#8 key material")
				}

				wrongParent := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.ECCSRKTemplate)
				wrongNamed := tpm2.NamedHandle{Handle: wrongParent.ObjectHandle, Name: wrongParent.Name}
				load := func(parentHandle tpm2.NamedHandle, priv []byte, pub tpm2.TPM2BPublic) error {
					_, err := (tpm2.Load{
						ParentHandle: parentHandle,
						InPrivate:    tpm2.TPM2BPrivate{Buffer: priv},
						InPublic:     pub,
					}).Execute(tr)
					return err
				}
				if err := load(wrongNamed, blob, cr.OutPublic); !errors.Is(err, tpm2.TPMRCIntegrity) {
					t.Fatalf("Load under wrong parent: %v, want TPM_RC_INTEGRITY", err)
				}

				for _, tc := range []struct {
					name string
					blob []byte
				}{
					{"tag", func() []byte {
						b := bytes.Clone(blob)
						b[len(b)-1] ^= 0x01
						return b
					}()},
					{"nonce", func() []byte {
						b := bytes.Clone(blob)
						b[len("TSIMENV1")] ^= 0x01
						return b
					}()},
					{"truncated", blob[:len(blob)-1]},
					{"magic", func() []byte {
						b := bytes.Clone(blob)
						copy(b, []byte("TSIMPRIV"))
						return b
					}()},
				} {
					if err := load(parentNamed, tc.blob, cr.OutPublic); !errors.Is(err, tpm2.TPMRCIntegrity) {
						t.Fatalf("Load of modified %s: %v, want TPM_RC_INTEGRITY", tc.name, err)
					}
				}
				pub, err := cr.OutPublic.Contents()
				if err != nil {
					t.Fatalf("OutPublic.Contents: %v", err)
				}
				modifiedPub := *pub
				modifiedPub.AuthPolicy.Buffer = bytes.Repeat([]byte{0x5a}, 32)
				if err := load(parentNamed, blob, tpm2.New2B(modifiedPub)); !errors.Is(err, tpm2.TPMRCIntegrity) {
					t.Fatalf("Load with modified public area: %v, want TPM_RC_INTEGRITY", err)
				}

				lr, err := (tpm2.Load{
					ParentHandle: parentNamed,
					InPrivate:    cr.OutPrivate,
					InPublic:     cr.OutPublic,
				}).Execute(tr)
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				wantName := qnTestObjectName(t, pub)
				if !bytes.Equal(lr.Name.Buffer, wantName) {
					t.Fatalf("Load Name %x, want %x", lr.Name.Buffer, wantName)
				}
				rp, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
				if err != nil {
					t.Fatalf("ReadPublic: %v", err)
				}
				if !bytes.Equal(rp.Name.Buffer, wantName) {
					t.Fatalf("ReadPublic Name %x, want %x", rp.Name.Buffer, wantName)
				}
				signChild := func(named tpm2.NamedHandle) error {
					h, err := (tpm2.Hash{
						Data:      tpm2.TPM2BMaxBuffer{Buffer: []byte("private-area-sign")},
						HashAlg:   tpm2.TPMAlgSHA256,
						Hierarchy: tpm2.TPMRHOwner,
					}).Execute(tr)
					if err != nil {
						return err
					}
					_, err = (tpm2.Sign{
						KeyHandle:  tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(password)},
						Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
						Validation: h.Validation,
					}).Execute(tr)
					return err
				}
				if err := signChild(tpm2.NamedHandle{Handle: lr.ObjectHandle, Name: lr.Name}); err != nil {
					t.Fatalf("Sign with loaded key: %v", err)
				}

				if err := s.Restart(); err != nil {
					t.Fatalf("Restart: %v", err)
				}
				parent2 := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
				if !bytes.Equal(parent2.Name.Buffer, parent.Name.Buffer) {
					t.Fatalf("recreated primary Name %x, want %x", parent2.Name.Buffer, parent.Name.Buffer)
				}
				lr2, err := (tpm2.Load{
					ParentHandle: tpm2.NamedHandle{Handle: parent2.ObjectHandle, Name: parent2.Name},
					InPrivate:    cr.OutPrivate,
					InPublic:     cr.OutPublic,
				}).Execute(tr)
				if err != nil {
					t.Fatalf("Load after Restart: %v", err)
				}
				if !bytes.Equal(lr2.Name.Buffer, wantName) {
					t.Fatalf("Name after Restart %x, want %x", lr2.Name.Buffer, wantName)
				}
				if err := signChild(tpm2.NamedHandle{Handle: lr2.ObjectHandle, Name: lr2.Name}); err != nil {
					t.Fatalf("Sign after Restart: %v", err)
				}
			})
		}
	}
}

func TestPrivateAreaLegacyCleartextBehavior(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := signTemplate(tpm2.TPMAlgECC)
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	x, y := raw[1:33], raw[33:]
	pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: x},
		Y: tpm2.TPM2BECCParameter{Buffer: y},
	})
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("legacy-private-password")
	makeBlob := func(parentName []byte) []byte {
		out := []byte("TSIMPRIV")
		put := func(b []byte) {
			out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
			out = append(out, b...)
		}
		put(der)
		put(password)
		put(nil)
		put(parentName)
		put(tpm2.Marshal(pub))
		return out
	}

	for _, tc := range []struct {
		name    string
		profile tpmsim.Profile
		refuse  bool
	}{
		{"enrollment", tpmsim.DefaultProfile(), false},
		{"platform", tpmsim.DefaultProfile().WithPlatformCommands(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := tpmsim.NewBuilder().Profile(tc.profile).
				With(tpmsim.WithSeed([]byte("private-area-legacy-" + tc.name))).Open()
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			tr := s.Transport()
			parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
			blob := makeBlob(parent.Name.Buffer)
			if !bytes.Contains(blob, password) || !bytes.Contains(blob, der) {
				t.Fatal("fixture is not a cleartext legacy private area")
			}
			lr, err := (tpm2.Load{
				ParentHandle: tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name},
				InPrivate:    tpm2.TPM2BPrivate{Buffer: blob},
				InPublic:     tpm2.New2B(pub),
			}).Execute(tr)
			if tc.refuse {
				if !errors.Is(err, tpm2.TPMRCIntegrity) {
					t.Fatalf("platform Load of legacy cleartext: %v, want TPM_RC_INTEGRITY", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("enrollment Load of legacy cleartext: %v", err)
			}
			wantName := qnTestObjectName(t, &pub)
			if !bytes.Equal(lr.Name.Buffer, wantName) {
				t.Fatalf("legacy Load Name %x, want %x", lr.Name.Buffer, wantName)
			}
		})
	}
}
