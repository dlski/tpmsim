package conformance_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func mobilityChildTemplate(policy []byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		}),
	}
}

func mobilityChildTemplateFor(policy []byte, pub *ecdsa.PublicKey) tpm2.TPMTPublic {
	tmpl := mobilityChildTemplate(policy)
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		panic("mobility test: invalid P-256 public point")
	}
	tmpl.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[1:33]...)},
		Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[33:65]...)},
	})
	return tmpl
}

func mobilityRSAStoragePublic(pub *rsa.PublicKey, attrs tpm2.TPMAObject) tpm2.TPMTPublic {
	tmpl := tpm2.RSASRKTemplate
	tmpl.ObjectAttributes = attrs
	modulus := make([]byte, pub.Size())
	pub.N.FillBytes(modulus)
	tmpl.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: modulus})
	return tmpl
}

func mobilityDupPolicyDigest(t *testing.T, tr transport.TPM) []byte {
	t.Helper()
	ps := startPolicySession(t, tr, tpm2.TPMSETrial)
	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCDuplicate}).Execute(tr); err != nil {
		t.Fatalf("PolicyCommandCode(Duplicate): %v", err)
	}
	digest := policyDigest(t, tr, ps)
	if _, err := (tpm2.FlushContext{FlushHandle: ps}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(trial): %v", err)
	}
	return digest
}

func mobilityCreateAndLoadChild(t *testing.T, tr transport.TPM, parentHandle tpm2.TPMHandle, parentName tpm2.TPM2BName, policy, password []byte) (*tpm2.CreateResponse, *tpm2.LoadResponse) {
	t.Helper()
	parent := tpm2.NamedHandle{Handle: parentHandle, Name: parentName}
	cr, err := (tpm2.Create{
		ParentHandle: parent,
		InPublic:     tpm2.New2B(mobilityChildTemplate(policy)),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: password},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create child: %v", err)
	}
	lr, err := (tpm2.Load{
		ParentHandle: parent,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load child: %v", err)
	}
	return cr, lr
}

func mobilityRunDuplicate(t *testing.T, tr transport.TPM, childHandle tpm2.TPMHandle, childName tpm2.TPM2BName, parentHandle tpm2.TPMHandle, parentName tpm2.TPM2BName, sym tpm2.TPMTSymDef, encKey tpm2.TPM2BData) (*tpm2.DuplicateResponse, error) {
	t.Helper()
	sess, closeSess, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		t.Fatalf("PolicySession: %v", err)
	}
	if _, err := (tpm2.PolicyCommandCode{PolicySession: sess.Handle(), Code: tpm2.TPMCCDuplicate}).Execute(tr); err != nil {
		_ = closeSess()
		t.Fatalf("PolicyCommandCode(Duplicate): %v", err)
	}
	cmd := tpm2.Duplicate{
		ObjectHandle:    tpm2.AuthHandle{Handle: childHandle, Name: childName, Auth: sess},
		EncryptionKeyIn: encKey,
		Symmetric:       sym,
	}
	if parentHandle == tpm2.TPMRHNull {
		cmd.NewParentHandle = tpm2.TPMRHNull
	} else {
		cmd.NewParentHandle = tpm2.NamedHandle{Handle: parentHandle, Name: parentName}
	}
	rsp, err := cmd.Execute(tr)
	if cerr := closeSess(); cerr != nil && err == nil {
		t.Fatalf("FlushContext(policy): %v", cerr)
	}
	return rsp, err
}

func mobilityRunImport(t *testing.T, tr transport.TPM, parentHandle tpm2.TPMHandle, parentName tpm2.TPM2BName, pub *tpm2.TPMTPublic, duplicate, seed []byte, sym tpm2.TPMTSymDef, encKey []byte) (*tpm2.ImportResponse, error) {
	t.Helper()
	return (tpm2.Import{
		ParentHandle: tpm2.AuthHandle{
			Handle: parentHandle,
			Name:   parentName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		EncryptionKey: tpm2.TPM2BData{Buffer: encKey},
		ObjectPublic:  tpm2.New2B(*pub),
		Duplicate:     tpm2.TPM2BPrivate{Buffer: duplicate},
		InSymSeed:     tpm2.TPM2BEncryptedSecret{Buffer: seed},
		Symmetric:     sym,
	}).Execute(tr)
}

func mobilitySyntheticSensitive(priv *ecdsa.PrivateKey, auth []byte) tpm2.TPMTSensitive {
	paddedAuth := make([]byte, 32)
	copy(paddedAuth, auth)
	scalar, err := priv.Bytes()
	if err != nil {
		panic(err)
	}
	return tpm2.TPMTSensitive{
		SensitiveType: tpm2.TPMAlgECC,
		AuthValue:     tpm2.TPM2BAuth{Buffer: paddedAuth},
		SeedValue:     tpm2.TPM2BDigest{},
		Sensitive: tpm2.NewTPMUSensitiveComposite(
			tpm2.TPMAlgECC,
			&tpm2.TPM2BECCParameter{Buffer: scalar},
		),
	}
}

func mobilityCreateDuplicate(t *testing.T, parentPub, childPub *tpm2.TPMTPublic, sensitive tpm2.TPMTSensitive) ([]byte, []byte) {
	t.Helper()
	name, err := tpm2.ObjectName(childPub)
	if err != nil {
		t.Fatalf("ObjectName(child): %v", err)
	}
	encapsulationKey, err := tpm2.ImportEncapsulationKey(parentPub)
	if err != nil {
		t.Fatalf("ImportEncapsulationKey(parent): %v", err)
	}
	duplicate, seed, err := tpm2.CreateDuplicate(crand.Reader, encapsulationKey, name.Buffer, tpm2.Marshal(sensitive))
	if err != nil {
		t.Fatalf("CreateDuplicate: %v", err)
	}
	return duplicate, seed
}

func mobilityVerifyECDSA(t *testing.T, pub *ecdsa.PublicKey, digest []byte, sig tpm2.TPMTSignature) {
	t.Helper()
	es, err := sig.Signature.ECDSA()
	if err != nil {
		t.Fatalf("ECDSA signature details: %v", err)
	}
	r := new(big.Int).SetBytes(es.SignatureR.Buffer)
	s := new(big.Int).SetBytes(es.SignatureS.Buffer)
	if !ecdsa.Verify(pub, digest, r, s) {
		t.Fatal("imported key signature does not verify under the original public key")
	}
}

func TestDuplicateImportRoundTrip(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("mobility-roundtrip")))
	tr := s.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	policy := mobilityDupPolicyDigest(t, tr)
	password := []byte("mobility-roundtrip-auth")
	cr, child := mobilityCreateAndLoadChild(t, tr, parent.ObjectHandle, parent.Name, policy, password)
	nullSym := tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}

	dup, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, parent.ObjectHandle, parent.Name, nullSym, tpm2.TPM2BData{})
	if err != nil {
		t.Fatalf("Duplicate: %v", err)
	}
	if len(dup.EncryptionKeyOut.Buffer) != 0 || len(dup.Duplicate.Buffer) == 0 || len(dup.OutSymSeed.Buffer) == 0 {
		t.Fatalf("Duplicate response has wrong wrapper shape: keyOut=%d duplicate=%d seed=%d",
			len(dup.EncryptionKeyOut.Buffer), len(dup.Duplicate.Buffer), len(dup.OutSymSeed.Buffer))
	}

	if _, err := (tpm2.FlushContext{FlushHandle: child.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(original child): %v", err)
	}
	imp, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, mustMobilityPub(t, cr.OutPublic), dup.Duplicate.Buffer, dup.OutSymSeed.Buffer, nullSym, nil)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	loaded, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    imp.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load imported key: %v", err)
	}

	payload := []byte("mobility-imported-signature")
	h, err := (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: payload},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	sig, err := (tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: loaded.ObjectHandle,
			Name:   loaded.Name,
			Auth:   tpm2.PasswordAuth(password),
		},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Sign with imported key: %v", err)
	}
	wantDigest := sha256.Sum256(payload)
	if !bytes.Equal(h.OutHash.Buffer, wantDigest[:]) {
		t.Fatal("Hash command digest mismatch in test fixture")
	}
	childPub := mustMobilityPub(t, cr.OutPublic)
	pubAny, err := tpm2.Pub(*childPub)
	if err != nil {
		t.Fatalf("Pub(child): %v", err)
	}
	mobilityVerifyECDSA(t, pubAny.(*ecdsa.PublicKey), h.OutHash.Buffer, sig.Signature)
}

func TestImportGoTPMCreateDuplicate(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("mobility-go-tpm-import")))
	tr := s.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	parentPub := mustMobilityPub(t, parent.OutPublic)
	policy := mobilityDupPolicyDigest(t, tr)

	synthetic, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pub := mobilityChildTemplateFor(policy, &synthetic.PublicKey)
	password := []byte("synthetic-mobility-auth")
	sensitive := mobilitySyntheticSensitive(synthetic, password)
	duplicate, seed := mobilityCreateDuplicate(t, parentPub, &pub, sensitive)

	imp, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pub, duplicate, seed, tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, nil)
	if err != nil {
		t.Fatalf("Import standard CreateDuplicate output: %v", err)
	}
	loaded, err := (tpm2.Load{
		ParentHandle: parentNamed,
		InPrivate:    imp.OutPrivate,
		InPublic:     tpm2.New2B(pub),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load imported standard key: %v", err)
	}
	payload := []byte("standard-duplicate-signature")
	h, err := (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: payload},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	sig, err := (tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: loaded.ObjectHandle,
			Name:   loaded.Name,
			Auth:   tpm2.PasswordAuth(password),
		},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Sign with imported synthetic key: %v", err)
	}
	mobilityVerifyECDSA(t, &synthetic.PublicKey, h.OutHash.Buffer, sig.Signature)
}

func TestDuplicateMobilityErrors(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("mobility-duplicate-errors")))
	tr := s.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	parentNamed := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}
	policy := mobilityDupPolicyDigest(t, tr)
	password := []byte("mobility-error-auth")
	_, child := mobilityCreateAndLoadChild(t, tr, parent.ObjectHandle, parent.Name, policy, password)
	nullSym := tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}

	t.Run("password auth refused", func(t *testing.T) {
		_, err := (tpm2.Duplicate{
			ObjectHandle: tpm2.AuthHandle{
				Handle: child.ObjectHandle,
				Name:   child.Name,
				Auth:   tpm2.PasswordAuth(password),
			},
			NewParentHandle: parentNamed,
			Symmetric:       nullSym,
		}).Execute(tr)
		if err == nil {
			t.Fatal("Duplicate accepted password authorization")
		}
		if !errors.Is(err, tpm2.TPMRCAuthUnavailable) && !errors.Is(err, tpm2.TPMRCAuthType) && !errors.Is(err, tpm2.TPMRCPolicyFail) {
			t.Fatalf("password Duplicate error = %v, want auth/policy refusal", err)
		}
	})

	t.Run("clear parent refused", func(t *testing.T) {
		_, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, tpm2.TPMRHNull, tpm2.TPM2BName{}, nullSym, tpm2.TPM2BData{})
		extRequireHandle(t, err, tpm2.TPMRCHierarchy, 2)
	})

	t.Run("nonempty inner key", func(t *testing.T) {
		_, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, parent.ObjectHandle, parent.Name, nullSym, tpm2.TPM2BData{Buffer: []byte{1}})
		extRequireParam(t, err, tpm2.TPMRCSize, 1)
	})

	t.Run("inner wrapper refused", func(t *testing.T) {
		innerSym := tpm2.TPMTSymDef{
			Algorithm: tpm2.TPMAlgAES,
			KeyBits:   tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(128)),
			Mode:      tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB),
		}
		_, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, parent.ObjectHandle, parent.Name, innerSym, tpm2.TPM2BData{})
		extRequireParam(t, err, tpm2.TPMRCSymmetric, 2)
	})

	t.Run("non-storage parent", func(t *testing.T) {
		_, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, child.ObjectHandle, child.Name, nullSym, tpm2.TPM2BData{})
		extRequireHandle(t, err, tpm2.TPMRCType, 2)
	})

	t.Run("fixed child", func(t *testing.T) {
		fixed := mobilityChildTemplate(policy)
		fixed.ObjectAttributes.FixedTPM = true
		fixed.ObjectAttributes.FixedParent = true
		cr, err := (tpm2.Create{
			ParentHandle: parentNamed,
			InPublic:     tpm2.New2B(fixed),
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: password},
			}},
		}).Execute(tr)
		if err != nil {
			t.Fatalf("Create fixed child: %v", err)
		}
		lr, err := (tpm2.Load{ParentHandle: parentNamed, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr)
		if err != nil {
			t.Fatalf("Load fixed child: %v", err)
		}
		_, err = mobilityRunDuplicate(t, tr, lr.ObjectHandle, lr.Name, parent.ObjectHandle, parent.Name, nullSym, tpm2.TPM2BData{})
		extRequireHandle(t, err, tpm2.TPMRCAttributes, 1)
	})
}

func TestDuplicateToExternalNewParent(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("mobility-external-parent")))
	tr := s.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	policy := mobilityDupPolicyDigest(t, tr)
	_, child := mobilityCreateAndLoadChild(t, tr, parent.ObjectHandle, parent.Name, policy, []byte("external-parent-auth"))
	externalKey := extGenRSA(t)
	externalPub := mobilityRSAStoragePublic(&externalKey.PublicKey, tpm2.TPMAObject{
		UserWithAuth: true,
		Restricted:   true,
		Decrypt:      true,
	})
	external := extLoadPublic(t, tr, externalPub, tpm2.TPMRHOwner)

	dup, err := mobilityRunDuplicate(t, tr, child.ObjectHandle, child.Name, external.ObjectHandle, external.Name, tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, tpm2.TPM2BData{})
	if err != nil {
		t.Fatalf("Duplicate to external storage parent: %v", err)
	}
	if len(dup.OutSymSeed.Buffer) == 0 || len(dup.Duplicate.Buffer) == 0 {
		t.Fatal("Duplicate to external parent returned an empty wrapper")
	}
}

func TestImportMobilityErrors(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("mobility-import-errors")))
	tr := s.Transport()
	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	parentPub := mustMobilityPub(t, parent.OutPublic)
	policy := mobilityDupPolicyDigest(t, tr)
	nullSym := tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}

	keyA, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(A): %v", err)
	}
	pubA := mobilityChildTemplateFor(policy, &keyA.PublicKey)
	sensA := mobilitySyntheticSensitive(keyA, []byte("auth-a"))
	dupA, seedA := mobilityCreateDuplicate(t, parentPub, &pubA, sensA)

	t.Run("clear import refused", func(t *testing.T) {
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, dupA, nil, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCAttributes, 4)
	})

	t.Run("outer integrity", func(t *testing.T) {
		bad := append([]byte(nil), dupA...)
		bad[len(bad)-1] ^= 0x01
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, bad, seedA, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCIntegrity, 3)
	})

	t.Run("seed decrypt", func(t *testing.T) {
		bad := append([]byte(nil), seedA...)
		bad[len(bad)-1] ^= 0x01
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, dupA, bad, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCValue, 4)
	})

	t.Run("wrong parent", func(t *testing.T) {
		other := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSASRKTemplate)
		_, err := mobilityRunImport(t, tr, other.ObjectHandle, other.Name, &pubA, dupA, seedA, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCValue, 4)
	})

	t.Run("inner wrapper refused", func(t *testing.T) {
		innerSym := tpm2.TPMTSymDef{
			Algorithm: tpm2.TPMAlgAES,
			KeyBits:   tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(128)),
			Mode:      tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB),
		}
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, dupA, seedA, innerSym, bytes.Repeat([]byte{1}, 16))
		extRequireParam(t, err, tpm2.TPMRCSymmetric, 5)
	})

	t.Run("encryption key size", func(t *testing.T) {
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, dupA, seedA, nullSym, []byte{1})
		extRequireParam(t, err, tpm2.TPMRCSize, 1)
	})

	t.Run("fixed public", func(t *testing.T) {
		badPub := pubA
		badPub.ObjectAttributes.FixedParent = true
		_, err := mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &badPub, dupA, seedA, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCAttributes, 2)
	})

	t.Run("unsupported child curve", func(t *testing.T) {
		badPub := mobilityChildTemplateFor(policy, &keyA.PublicKey)
		parms, err := badPub.Parameters.ECCDetail()
		if err != nil {
			t.Fatalf("ECCDetail: %v", err)
		}
		parms.CurveID = tpm2.TPMECCNistP384
		badDup, badSeed := mobilityCreateDuplicate(t, parentPub, &badPub, sensA)
		_, err = mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &badPub, badDup, badSeed, nullSym, nil)
		extRequireParam(t, err, tpm2.TPMRCCurve, 2)
	})

	t.Run("public binding", func(t *testing.T) {
		keyB, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(B): %v", err)
		}
		sensB := mobilitySyntheticSensitive(keyB, []byte("auth-a"))
		badDup, badSeed := mobilityCreateDuplicate(t, parentPub, &pubA, sensB)
		_, err = mobilityRunImport(t, tr, parent.ObjectHandle, parent.Name, &pubA, badDup, badSeed, nullSym, nil)
		if !errors.Is(err, tpm2.TPMRCBinding) {
			t.Fatalf("binding mismatch error = %v, want TPM_RC_BINDING", err)
		}
	})
}

func mustMobilityPub(t *testing.T, in tpm2.TPM2BPublic) *tpm2.TPMTPublic {
	t.Helper()
	pub, err := in.Contents()
	if err != nil {
		t.Fatalf("TPM2BPublic.Contents: %v", err)
	}
	return pub
}
