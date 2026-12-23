package tpmsim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

func testImageKeyObject(t *testing.T) *object {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := &tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true,
			SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
	}
	if err := fillUnique(pub, key); err != nil {
		t.Fatal(err)
	}
	name, err := objectName(pub)
	if err != nil {
		t.Fatal(err)
	}
	qn, err := qualifiedName(pub.NameAlg, handleName(tpm2.TPMRHOwner), name)
	if err != nil {
		t.Fatal(err)
	}
	return &object{Handle: 0x80000000, Public: pub, Area: tpm2.Marshal(*pub), Name: name,
		QualifiedName: qn, Auth: []byte("auth"), Priv: key, Parent: 0x80000001,
		Hierarchy: tpm2.TPMRHOwner, Lifetime: 7, ParentLifetime: 6}
}

func testImageSealedObject(t *testing.T) *object {
	t.Helper()
	secret := []byte("sealed secret")
	pub := &tpm2.TPMTPublic{
		Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{
			Buffer: tpmalg.Digest(tpm2.TPMAlgSHA256, secret),
		}),
	}
	name, err := objectName(pub)
	if err != nil {
		t.Fatal(err)
	}
	qn, err := qualifiedName(pub.NameAlg, handleName(tpm2.TPMRHOwner), name)
	if err != nil {
		t.Fatal(err)
	}
	return &object{Handle: 0x80000000, Public: pub, Area: tpm2.Marshal(*pub), Name: name,
		QualifiedName: qn, Auth: []byte("auth"), sealed: secret, Parent: 0x80000001,
		Hierarchy: tpm2.TPMRHOwner}
}

func TestObjectImageKeyAndSealedRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		obj  *object
		key  bool
	}{{"key", testImageKeyObject(t), true}, {"sealed", testImageSealedObject(t), false}} {
		t.Run(tc.name, func(t *testing.T) {
			img, err := encodeObject(tc.obj)
			if err != nil {
				t.Fatal(err)
			}
			if (len(img.Key) != 0) != tc.key || (len(img.Sealed) != 0) == tc.key {
				t.Fatalf("wrong material fields: %+v", img)
			}
			got, err := decodeObject(img)
			if err != nil {
				t.Fatal(err)
			}
			if got.Handle != tc.obj.Handle || got.Parent != tc.obj.Parent || got.Hierarchy != tc.obj.Hierarchy ||
				!bytes.Equal(got.Area, tc.obj.Area) || !bytes.Equal(got.Name, tc.obj.Name) ||
				!bytes.Equal(got.QualifiedName, tc.obj.QualifiedName) || !bytes.Equal(got.Auth, tc.obj.Auth) {
				t.Fatalf("round trip changed metadata: %+v", got)
			}
			if got.Lifetime != 0 || got.ParentLifetime != 0 {
				t.Fatalf("lifetimes carried: %+v", got)
			}
			if tc.key {
				if got.Priv == nil || !imageKeyEqual(got.Priv.Public(), tc.obj.Priv.Public()) || got.sealed != nil {
					t.Fatalf("key mismatch: %+v", got)
				}
			} else if got.Priv != nil || !bytes.Equal(got.sealed, tc.obj.sealed) {
				t.Fatalf("sealed mismatch: %+v", got)
			}
		})
	}
}

func TestObjectImageRejectsInvalid(t *testing.T) {
	key, _ := encodeObject(testImageKeyObject(t))
	sealed, _ := encodeObject(testImageSealedObject(t))
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalPKCS8PrivateKey(other)
	badAlg := append([]byte(nil), key.QualifiedName...)
	badAlg[0] ^= 0xff

	cases := []struct {
		name string
		img  objectImage
	}{
		{"malformed public", func() objectImage { x := key; x.Public = []byte{1, 2, 3}; return x }()},
		{"trailing public", func() objectImage { x := key; x.Public = append(append([]byte(nil), key.Public...), 0); return x }()},
		{"mismatched key", func() objectImage { x := key; x.Key = otherDER; return x }()},
		{"asymmetric sealed", func() objectImage { x := key; x.Sealed = []byte("bad"); return x }()},
		{"sealed key", func() objectImage { x := sealed; x.Key = []byte("bad"); return x }()},
		{"bad qn length", func() objectImage { x := key; x.QualifiedName = []byte{1, 2, 3}; return x }()},
		{"bad qn alg", func() objectImage { x := key; x.QualifiedName = badAlg; return x }()},
		{"bad hierarchy", func() objectImage { x := key; x.Hierarchy = 0xdead; return x }()},
	}
	for _, tc := range cases {
		if _, err := decodeObject(tc.img); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	badObj := testImageKeyObject(t)
	badObj.sealed = []byte("bad")
	if _, err := encodeObject(badObj); err == nil {
		t.Error("inconsistent encode accepted")
	}
}
