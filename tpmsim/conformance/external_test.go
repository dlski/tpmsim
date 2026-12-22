package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func extParamRC(rc tpm2.TPMRC, index int) uint32 {
	return uint32(rc) | 0x40 | (uint32(index) << 8)
}

func extRequireParam(t *testing.T, err error, canon tpm2.TPMRC, index int) {
	t.Helper()
	if err == nil {
		t.Fatalf("command succeeded, want %v parameter %d", canon, index)
	}
	if !errors.Is(err, canon) {
		t.Fatalf("error %v, want %v", err, canon)
	}
	var fe tpm2.TPMFmt1Error
	if !errors.As(err, &fe) {
		t.Fatalf("error %v is not a FMT1 error", err)
	}
	ok, got := fe.Parameter()
	if !ok || got != index {
		t.Fatalf("error %v parameter = %d/%v, want %d", err, got, ok, index)
	}
}

func extRequireHandle(t *testing.T, err error, canon tpm2.TPMRC, index int) {
	t.Helper()
	if err == nil {
		t.Fatalf("command succeeded, want %v handle %d", canon, index)
	}
	if !errors.Is(err, canon) {
		t.Fatalf("error %v, want %v", err, canon)
	}
	var fe tpm2.TPMFmt1Error
	if !errors.As(err, &fe) {
		t.Fatalf("error %v is not a FMT1 error", err)
	}
	ok, got := fe.Handle()
	if !ok || got != index {
		t.Fatalf("error %v handle = %d/%v, want %d", err, got, ok, index)
	}
}

func extGenRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	for {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey: %v", err)
		}
		if k.N.BitLen() == 2048 {
			return k
		}
	}
}

func extGenECC(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return k
}

func extSignAttrs() tpm2.TPMAObject {
	return tpm2.TPMAObject{SignEncrypt: true, UserWithAuth: true}
}

func extRSAPublic(pub *rsa.PublicKey, scheme tpm2.TPMAlgID, attrs tpm2.TPMAObject) tpm2.TPMTPublic {
	size := (pub.N.BitLen() + 7) / 8
	modulus := make([]byte, size)
	pub.N.FillBytes(modulus)
	params := &tpm2.TPMSRSAParms{KeyBits: tpm2.TPMKeyBits(size * 8)}
	switch scheme {
	case tpm2.TPMAlgRSASSA:
		params.Scheme = tpm2.TPMTRSAScheme{
			Scheme:  scheme,
			Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
		}
	case tpm2.TPMAlgRSAPSS:
		params.Scheme = tpm2.TPMTRSAScheme{
			Scheme:  scheme,
			Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256}),
		}
	}
	return tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgRSA,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: attrs,
		Parameters:       tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, params),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{
			Buffer: modulus,
		}),
	}
}

func extECCPublic(pub *ecdsa.PublicKey, scheme tpm2.TPMAlgID, attrs tpm2.TPMAObject) tpm2.TPMTPublic {
	size := (pub.Curve.Params().BitSize + 7) / 8
	raw, err := pub.Bytes()
	if err != nil {
		panic(err)
	}
	x, y := raw[1:1+size], raw[1+size:]
	params := &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}
	if scheme != tpm2.TPMAlgNull {
		params.Scheme = tpm2.TPMTECCScheme{
			Scheme:  scheme,
			Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		}
	}
	return tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgECC,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: attrs,
		Parameters:       tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, params),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: x},
			Y: tpm2.TPM2BECCParameter{Buffer: y},
		}),
	}
}

func extSign(t *testing.T, signer crypto.Signer, alg tpm2.TPMAlgID, digest []byte) tpm2.TPMTSignature {
	t.Helper()
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		if alg != tpm2.TPMAlgECDSA {
			t.Fatalf("unsupported ECDSA scheme %v", alg)
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		return tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgECDSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
				Hash:       tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, size))},
				SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, size))},
			}),
		}
	case *rsa.PrivateKey:
		var sig []byte
		var err error
		switch alg {
		case tpm2.TPMAlgRSASSA:
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest)
		case tpm2.TPMAlgRSAPSS:
			sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       crypto.SHA256,
			})
		default:
			t.Fatalf("unsupported RSA scheme %v", alg)
		}
		if err != nil {
			t.Fatalf("RSA sign: %v", err)
		}
		return tpm2.TPMTSignature{
			SigAlg: alg,
			Signature: tpm2.NewTPMUSignature(alg, &tpm2.TPMSSignatureRSA{
				Hash: tpm2.TPMAlgSHA256,
				Sig:  tpm2.TPM2BPublicKeyRSA{Buffer: sig},
			}),
		}
	}
	t.Fatalf("unsupported signer %T", signer)
	return tpm2.TPMTSignature{}
}

func extLoadPublic(t *testing.T, tr interface {
	Send([]byte) ([]byte, error)
}, pub tpm2.TPMTPublic, hier tpm2.TPMHandle) *tpm2.LoadExternalResponse {
	t.Helper()
	r, err := (tpm2.LoadExternal{
		InPublic:  tpm2.New2B(pub),
		Hierarchy: hier,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("LoadExternal: %v", err)
	}
	return r
}

func extAuthorizerDigest(keyName, policyRef []byte) []byte {
	firstInput := make([]byte, 32)
	firstInput = binary.BigEndian.AppendUint32(firstInput, uint32(tpm2.TPMCCPolicyAuthorize))
	firstInput = append(firstInput, keyName...)
	first := sha256.Sum256(firstInput)
	secondInput := append([]byte(nil), first[:]...)
	secondInput = append(secondInput, policyRef...)
	second := sha256.Sum256(secondInput)
	return second[:]
}

func extPolicyAuthorizeParams(approved, policyRef, keySign []byte, tag tpm2.TPMST, hier tpm2.TPMHandle, ticket []byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(approved)))
	p = append(p, approved...)
	p = binary.BigEndian.AppendUint16(p, uint16(len(policyRef)))
	p = append(p, policyRef...)
	p = binary.BigEndian.AppendUint16(p, uint16(len(keySign)))
	p = append(p, keySign...)
	p = binary.BigEndian.AppendUint16(p, uint16(tag))
	p = binary.BigEndian.AppendUint32(p, uint32(hier))
	p = binary.BigEndian.AppendUint16(p, uint16(len(ticket)))
	return append(p, ticket...)
}

func TestExternalLoadVerifyNameAndAlgorithms(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("external-load-verify")))
	tr := s.Transport()
	rsaPriv := extGenRSA(t)
	ecPriv := extGenECC(t)

	cases := []struct {
		name string
		priv crypto.Signer
		pub  tpm2.TPMTPublic
		alg  tpm2.TPMAlgID
	}{
		{"ecdsa", ecPriv, extECCPublic(&ecPriv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs()), tpm2.TPMAlgECDSA},
		{"rsassa", rsaPriv, extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgRSASSA, extSignAttrs()), tpm2.TPMAlgRSASSA},
		{"rsapss", rsaPriv, extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgRSAPSS, extSignAttrs()), tpm2.TPMAlgRSAPSS},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lr := extLoadPublic(t, tr, tc.pub, tpm2.TPMRHOwner)
			wantName, err := tpm2.ObjectName(&tc.pub)
			if err != nil {
				t.Fatalf("ObjectName: %v", err)
			}
			if !bytes.Equal(lr.Name.Buffer, wantName.Buffer) {
				t.Fatalf("LoadExternal Name %x, want %x", lr.Name.Buffer, wantName.Buffer)
			}
			rp, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
			if err != nil {
				t.Fatalf("ReadPublic: %v", err)
			}
			if !bytes.Equal(rp.Name.Buffer, lr.Name.Buffer) {
				t.Fatalf("ReadPublic Name %x, want %x", rp.Name.Buffer, lr.Name.Buffer)
			}
			if !bytes.Equal(rp.QualifiedName.Buffer, lr.Name.Buffer) {
				t.Fatalf("external QualifiedName %x, want Name %x", rp.QualifiedName.Buffer, lr.Name.Buffer)
			}

			digest := sha256.Sum256([]byte("external payload " + tc.name))
			sig := extSign(t, tc.priv, tc.alg, digest[:])
			vr, err := (tpm2.VerifySignature{
				KeyHandle: lr.ObjectHandle,
				Digest:    tpm2.TPM2BDigest{Buffer: digest[:]},
				Signature: sig,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("VerifySignature: %v", err)
			}
			if vr.Validation.Tag != tpm2.TPMSTVerified || vr.Validation.Hierarchy != tpm2.TPMRHOwner {
				t.Fatalf("validation ticket %+v", vr.Validation)
			}
			if len(vr.Validation.Digest.Buffer) != extSHA512Size {
				t.Fatalf("ticket digest is %d bytes, want %d", len(vr.Validation.Digest.Buffer), extSHA512Size)
			}

			wrong := sha256.Sum256([]byte("tampered payload"))
			_, err = (tpm2.VerifySignature{
				KeyHandle: lr.ObjectHandle,
				Digest:    tpm2.TPM2BDigest{Buffer: wrong[:]},
				Signature: sig,
			}).Execute(tr)
			extRequireParam(t, err, tpm2.TPMRCSignature, 2)

			// An external public-only key has no authorization value, so it
			// cannot be used as the signing key of TPM2_Sign.
			_, err = (tpm2.Sign{
				KeyHandle: tpm2.AuthHandle{
					Handle: lr.ObjectHandle,
					Name:   lr.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
				Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
			}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCAuthUnavailable) {
				t.Fatalf("Sign with an external key: %v, want TPM_RC_AUTH_UNAVAILABLE", err)
			}
		})
	}
}

const extSHA512Size = 64

func TestExternalTypedRejections(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("external-rejections")), tpmsim.WithMaxObjects(6))
	tr := s.Transport()
	rsaPriv := extGenRSA(t)
	ecPriv := extGenECC(t)
	rsaPub := extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgRSASSA, extSignAttrs())
	ecPub := extECCPublic(&ecPriv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	rsaKey := extLoadPublic(t, tr, rsaPub, tpm2.TPMRHOwner)
	ecKey := extLoadPublic(t, tr, ecPub, tpm2.TPMRHOwner)
	digest := sha256.Sum256([]byte("typed rejection"))

	ecSig := extSign(t, ecPriv, tpm2.TPMAlgECDSA, digest[:])
	_, err := (tpm2.VerifySignature{
		KeyHandle: rsaKey.ObjectHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: digest[:]},
		Signature: ecSig,
	}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCScheme, 2)

	rsaSig := extSign(t, rsaPriv, tpm2.TPMAlgRSASSA, digest[:])
	_, err = (tpm2.VerifySignature{
		KeyHandle: ecKey.ObjectHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: digest[:]},
		Signature: rsaSig,
	}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCScheme, 2)

	decPub := extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgNull, tpm2.TPMAObject{Decrypt: true, UserWithAuth: true})
	decKey := extLoadPublic(t, tr, decPub, tpm2.TPMRHOwner)
	_, err = (tpm2.VerifySignature{
		KeyHandle: decKey.ObjectHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: digest[:]},
		Signature: rsaSig,
	}).Execute(tr)
	extRequireHandle(t, err, tpm2.TPMRCAttributes, 1)

	_, err = (tpm2.LoadExternal{
		InPublic:  tpm2.New2B(ecPub),
		Hierarchy: tpm2.TPMHandle(0x12345678),
	}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCValue, 3)

	badEC := extECCPublic(&ecPriv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	point, err := badEC.Unique.ECC()
	if err != nil {
		t.Fatal(err)
	}
	point.X.Buffer = make([]byte, 32)
	point.Y.Buffer = make([]byte, 32)
	_, err = (tpm2.LoadExternal{InPublic: tpm2.New2B(badEC), Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCECCPoint, 2)

	badRSA := extRSAPublic(&rsaPriv.PublicKey, tpm2.TPMAlgRSASSA, extSignAttrs())
	mod, err := badRSA.Unique.RSA()
	if err != nil {
		t.Fatal(err)
	}
	mod.Buffer[0] &= 0x7f
	_, err = (tpm2.LoadExternal{InPublic: tpm2.New2B(badRSA), Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCKey, 2)

	badName := extECCPublic(&ecPriv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	badName.NameAlg = tpm2.TPMAlgSHA3256
	_, err = (tpm2.LoadExternal{InPublic: tpm2.New2B(badName), Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCHash, 2)

	// A non-empty inPrivate is rejected: this stage only loads public areas.
	pubBytes := tpm2.Marshal(ecPub)
	params := []byte{0, 1, 0}
	params = binary.BigEndian.AppendUint16(params, uint16(len(pubBytes)))
	params = append(params, pubBytes...)
	params = binary.BigEndian.AppendUint32(params, uint32(tpm2.TPMRHOwner))
	rc, _ := basicPlatformCall(t, s, tpm2.TPMCCLoadExternal, params...)
	if rc != extParamRC(tpm2.TPMRCValue, 1) {
		t.Fatalf("LoadExternal with inPrivate rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCValue, 1))
	}
}

func TestPolicyAuthorizeExternalTicket(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("external-policy-authorize")))
	tr := s.Transport()
	authPriv := extGenECC(t)
	authPub := extECCPublic(&authPriv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	authKey := extLoadPublic(t, tr, authPub, tpm2.TPMRHOwner)
	keyName := authKey.Name
	policyRef := []byte("external-policy-ref")
	expected := extAuthorizerDigest(keyName.Buffer, policyRef)
	hashSize := 32
	zero := make([]byte, hashSize)

	// Trial sessions validate keySign but skip approvedPolicy and the ticket,
	// and replace any prior digest rather than extending it.
	trial := startPolicySession(t, tr, tpm2.TPMSETrial)
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, trial,
		binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCGetRandom))); rc != 0 {
		t.Fatalf("trial PolicyCommandCode: rc=0x%03x", rc)
	}
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, trial, extPolicyAuthorizeParams(
		[]byte("not-the-session-digest"), policyRef, keyName.Buffer,
		tpm2.TPMSTVerified, tpm2.TPMRHEndorsement, nil)); rc != 0 {
		t.Fatalf("trial PolicyAuthorize: rc=0x%03x", rc)
	}
	if got := policyDigest(t, tr, trial); !bytes.Equal(got, expected) {
		t.Fatalf("trial PolicyAuthorize digest=%x, want %x", got, expected)
	}
	badHash := append([]byte{0x12, 0x34}, make([]byte, 4)...)
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, trial, extPolicyAuthorizeParams(
		zero, policyRef, badHash, tpm2.TPMSTVerified, tpm2.TPMRHOwner, nil)); rc != extParamRC(tpm2.TPMRCHash, 3) {
		t.Fatalf("trial bad keySign hash rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCHash, 3))
	}
	if got := policyDigest(t, tr, trial); !bytes.Equal(got, expected) {
		t.Fatalf("refused trial PolicyAuthorize changed digest to %x", got)
	}

	// Real-session refusals leave the digest untouched and carry the
	// reference parameter indices.
	realSess := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	ones := bytes.Repeat([]byte{1}, hashSize)
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, realSess, extPolicyAuthorizeParams(
		ones, policyRef, keyName.Buffer, tpm2.TPMSTVerified, tpm2.TPMRHOwner, nil)); rc != extParamRC(tpm2.TPMRCValue, 1) {
		t.Fatalf("approvedPolicy mismatch rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCValue, 1))
	}
	if got := policyDigest(t, tr, realSess); !bytes.Equal(got, zero) {
		t.Fatalf("approvedPolicy mismatch changed digest to %x", got)
	}
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, realSess, extPolicyAuthorizeParams(
		zero, policyRef, keyName.Buffer, tpm2.TPMSTVerified, tpm2.TPMRHOwner,
		bytes.Repeat([]byte{0xaa}, extSHA512Size))); rc != extParamRC(tpm2.TPMRCValue, 4) {
		t.Fatalf("bad ticket rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCValue, 4))
	}
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, realSess, extPolicyAuthorizeParams(
		zero, policyRef, keyName.Buffer, tpm2.TPMSTHashCheck, tpm2.TPMRHOwner, nil)); rc != extParamRC(tpm2.TPMRCTag, 4) {
		t.Fatalf("bad ticket tag rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCTag, 4))
	}
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, realSess, extPolicyAuthorizeParams(
		zero, policyRef, keyName.Buffer, tpm2.TPMSTVerified, tpm2.TPMHandle(0x12345678), nil)); rc != extParamRC(tpm2.TPMRCValue, 4) {
		t.Fatalf("bad ticket hierarchy rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCValue, 4))
	}
	shortName := append([]byte{0, 0x0b}, make([]byte, 31)...)
	if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, realSess, extPolicyAuthorizeParams(
		zero, policyRef, shortName, tpm2.TPMSTVerified, tpm2.TPMRHOwner, nil)); rc != extParamRC(tpm2.TPMRCSize, 3) {
		t.Fatalf("bad keySign size rc=0x%03x, want 0x%03x", rc, extParamRC(tpm2.TPMRCSize, 3))
	}
	if got := policyDigest(t, tr, realSess); !bytes.Equal(got, zero) {
		t.Fatalf("refused real PolicyAuthorize changed digest to %x", got)
	}

	// The object whose policy is the PolicyAuthorize(keySign, policyRef)
	// digest can be exercised once a real session consumes a valid ticket.
	objTmpl := signTemplate(tpm2.TPMAlgECC)
	objTmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: expected}
	obj := createPrimary(t, tr, tpm2.TPMRHOwner, objTmpl)

	sess, cleanup, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		t.Fatalf("PolicySession: %v", err)
	}
	defer func() { _ = cleanup() }()
	ps := sess.Handle()

	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCSign}).Execute(tr); err != nil {
		t.Fatalf("PolicyCommandCode: %v", err)
	}
	pgd, err := (tpm2.PolicyGetDigest{PolicySession: ps}).Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	approved := append([]byte(nil), pgd.PolicyDigest.Buffer...)
	if len(approved) != hashSize || bytes.Equal(approved, zero) {
		t.Fatalf("approvedPolicy %x is not a non-zero %d-byte digest", approved, hashSize)
	}

	h := sha256.New()
	h.Write(approved)
	h.Write(policyRef)
	authHash := h.Sum(nil)

	sig := extSign(t, authPriv, tpm2.TPMAlgECDSA, authHash)
	vr, err := (tpm2.VerifySignature{
		KeyHandle: authKey.ObjectHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: authHash},
		Signature: sig,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if vr.Validation.Tag != tpm2.TPMSTVerified || vr.Validation.Hierarchy != tpm2.TPMRHOwner ||
		len(vr.Validation.Digest.Buffer) != extSHA512Size {
		t.Fatalf("validation ticket %+v", vr.Validation)
	}
	if _, err := (tpm2.PolicyAuthorize{
		PolicySession:  ps,
		ApprovedPolicy: tpm2.TPM2BDigest{Buffer: approved},
		PolicyRef:      tpm2.TPM2BDigest{Buffer: policyRef},
		KeySign:        keyName,
		CheckTicket:    vr.Validation,
	}).Execute(tr); err != nil {
		t.Fatalf("PolicyAuthorize: %v", err)
	}
	final, err := (tpm2.PolicyGetDigest{PolicySession: ps}).Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest after PolicyAuthorize: %v", err)
	}
	if !bytes.Equal(final.PolicyDigest.Buffer, expected) {
		t.Fatalf("PolicyAuthorize digest=%x, want %x", final.PolicyDigest.Buffer, expected)
	}

	payload := sha256.Sum256([]byte("approved policy action"))
	if _, err := (tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: obj.ObjectHandle, Name: obj.Name, Auth: sess},
		Digest:    tpm2.TPM2BDigest{Buffer: payload[:]},
		Validation: tpm2.TPMTTKHashCheck{
			Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull,
		},
	}).Execute(tr); err != nil {
		t.Fatalf("Sign under authorized policy: %v", err)
	}
}
