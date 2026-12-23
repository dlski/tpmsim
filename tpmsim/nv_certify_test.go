package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"math/big"
	"testing"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

func nvCertTestOpen(t *testing.T, platform bool, seed string) *TPM {
	t.Helper()
	b := NewBuilder().With(WithSeed([]byte(seed)))
	if platform {
		b.Profile(DefaultProfile().WithPlatformCommands())
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nvCertTestAKTemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	return nvCertTestAKTemplateHash(alg, tpm2.TPMAlgSHA256)
}

func nvCertTestAKTemplateHash(alg, hash tpm2.TPMAlgID) tpm2.TPMTPublic {
	attrs := tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		Restricted:          true,
		SignEncrypt:         true,
	}
	if alg == tpm2.TPMAlgRSA {
		return tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgRSA,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				KeyBits: 2048,
				Scheme: tpm2.TPMTRSAScheme{
					Scheme:  tpm2.TPMAlgRSASSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: hash}),
				},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
		}
	}
	return tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgECC,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: attrs,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: hash}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		}),
	}
}

func nvCertTestCreatePrimary(t *testing.T, s *TPM, tmpl tpm2.TPMTPublic) *object {
	t.Helper()
	r, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tmpl),
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	obj := s.lookupObject(r.ObjectHandle)
	if obj == nil {
		t.Fatalf("CreatePrimary handle 0x%x has no object", uint32(r.ObjectHandle))
	}
	return obj
}

func nvCertTestDefine(t *testing.T, s *TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size uint16, data []byte) *nvArea {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: attrs, DataSize: size,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	n := s.device.nv.lookup(idx)
	if n == nil {
		t.Fatalf("defined NV index 0x%x is missing", uint32(idx))
	}
	if data != nil {
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: nvName(n)}},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
		}).Execute(s.Transport()); err != nil {
			t.Fatalf("NV_Write(0x%x): %v", uint32(idx), err)
		}
	}
	return n
}

func nvCertTestParams(qualifying []byte, scheme, hash tpm2.TPMAlgID, size, offset uint16) []byte {
	var w wire.Writer
	w.TPM2B(qualifying)
	w.U16(uint16(scheme))
	if scheme != tpm2.TPMAlgNull {
		w.U16(uint16(hash))
	}
	w.U16(size)
	w.U16(offset)
	return w.Bytes()
}

func nvCertTestRun(s *TPM, signerHandle, authHandle, idx tpm2.TPMHandle, params, substitute []byte) ([]byte, error) {
	c := &cmdCtx{
		handles:    []tpm2.TPMHandle{signerHandle, authHandle, idx},
		p:          wire.NewReader(params),
		substitute: substitute,
	}
	_, out, err := cmdNVCertify(s, c)
	return out, err
}

func nvCertTestParseAttest(t *testing.T, resp []byte) (typ tpm2.TPMST, signer, extra, body, attest, sig []byte) {
	t.Helper()
	r := wire.NewReader(resp)
	attest = append([]byte(nil), r.TPM2B()...)
	if r.Err() != nil {
		t.Fatalf("response attestation TPM2B: %v", r.Err())
	}
	sig = append([]byte(nil), r.Rest()...)
	ar := wire.NewReader(attest)
	if got := ar.U32(); got != uint32(tpm2.TPMGeneratedValue) {
		t.Fatalf("magic = 0x%x, want 0x%x", got, uint32(tpm2.TPMGeneratedValue))
	}
	typ = tpm2.TPMST(ar.U16())
	signer = append([]byte(nil), ar.TPM2B()...)
	extra = append([]byte(nil), ar.TPM2B()...)
	_ = ar.Take(8) // clock
	_ = ar.U32()   // resetCount
	_ = ar.U32()   // restartCount
	_ = ar.U8()    // safe
	_ = ar.Take(8) // firmwareVersion
	if ar.Err() != nil {
		t.Fatalf("TPMS_ATTEST common fields: %v", ar.Err())
	}
	body = append([]byte(nil), ar.Rest()...)
	return typ, signer, extra, body, attest, sig
}

func nvCertTestVerifySignature(t *testing.T, signer *object, attest, sigBytes []byte, hash tpm2.TPMAlgID) {
	t.Helper()
	h, ok := tpmalg.LookupHash(hash)
	if !ok {
		t.Fatalf("unsupported hash 0x%x", uint16(hash))
	}
	digest := h.Digest(attest)
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](sigBytes)
	if err != nil {
		t.Fatalf("TPMT_SIGNATURE: %v", err)
	}
	switch key := signer.Priv.(type) {
	case *ecdsa.PrivateKey:
		es, err := sig.Signature.ECDSA()
		if err != nil {
			t.Fatalf("ECDSA signature details: %v", err)
		}
		r := new(big.Int).SetBytes(es.SignatureR.Buffer)
		s := new(big.Int).SetBytes(es.SignatureS.Buffer)
		if !ecdsa.Verify(&key.PublicKey, digest, r, s) {
			t.Fatal("ECDSA attestation signature does not verify")
		}
	case *rsa.PrivateKey:
		rs, err := sig.Signature.RSASSA()
		if err != nil {
			t.Fatalf("RSASSA signature details: %v", err)
		}
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, h.Crypto, digest, rs.Sig.Buffer); err != nil {
			t.Fatalf("RSASSA attestation signature does not verify: %v", err)
		}
	default:
		t.Fatalf("signer has unexpected private key type %T", signer.Priv)
	}
}

func TestNVCertifyAttestations(t *testing.T) {
	attr := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true}
	payload := []byte("0123456789abcdef")
	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
	}{
		{"ecc", tpm2.TPMAlgECC},
		{"rsa", tpm2.TPMAlgRSA},
	} {
		alg := tc.alg
		t.Run(tc.name, func(t *testing.T) {
			s := nvCertTestOpen(t, false, "nv-certify-attest-"+tc.name)
			signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(alg))
			idx := tpm2.TPMHandle(0x01500100)
			n := nvCertTestDefine(t, s, idx, attr, uint16(len(payload)), payload)

			// Contents variant.
			qual := []byte("qualifying-contents")
			resp, err := nvCertTestRun(s, signer.Handle, tpm2.TPMRHOwner, idx,
				nvCertTestParams(qual, tpm2.TPMAlgNull, 0, 4, 2), nil)
			if err != nil {
				t.Fatalf("contents NV_Certify: %v", err)
			}
			typ, signerName, extra, body, attest, sig := nvCertTestParseAttest(t, resp)
			if typ != tpm2.TPMSTAttestNV {
				t.Fatalf("attestation type = 0x%x, want TPM_ST_ATTEST_NV", uint16(typ))
			}
			if !bytes.Equal(signerName, signer.Name) {
				t.Fatalf("qualifiedSigner %x, want ordinary name %x", signerName, signer.Name)
			}
			if !bytes.Equal(extra, qual) {
				t.Fatalf("extraData %x, want %x", extra, qual)
			}
			br := wire.NewReader(body)
			indexName := append([]byte(nil), br.TPM2B()...)
			offset := br.U16()
			contents := append([]byte(nil), br.TPM2B()...)
			if br.Err() != nil || br.Remaining() != 0 {
				t.Fatalf("NV_Certify body malformed: err=%v left=%d", br.Err(), br.Remaining())
			}
			if !bytes.Equal(indexName, nvName(n)) {
				t.Fatalf("indexName %x, want %x", indexName, nvName(n))
			}
			if offset != 2 {
				t.Fatalf("offset = %d, want 2", offset)
			}
			if !bytes.Equal(contents, payload[2:6]) {
				t.Fatalf("contents %x, want %x", contents, payload[2:6])
			}
			nvCertTestVerifySignature(t, signer, attest, sig, tpm2.TPMAlgSHA256)

			// Entire-index digest variant.
			qual = []byte("qualifying-digest")
			resp, err = nvCertTestRun(s, signer.Handle, tpm2.TPMRHOwner, idx,
				nvCertTestParams(qual, tpm2.TPMAlgNull, 0, 0, 0), nil)
			if err != nil {
				t.Fatalf("digest NV_Certify: %v", err)
			}
			typ, signerName, extra, body, attest, sig = nvCertTestParseAttest(t, resp)
			if typ != tpm2.TPMSTAttestNVDigest {
				t.Fatalf("attestation type = 0x%x, want TPM_ST_ATTEST_NV_DIGEST", uint16(typ))
			}
			if !bytes.Equal(signerName, signer.Name) {
				t.Fatalf("digest qualifiedSigner %x, want ordinary name %x", signerName, signer.Name)
			}
			if !bytes.Equal(extra, qual) {
				t.Fatalf("digest extraData %x, want %x", extra, qual)
			}
			br = wire.NewReader(body)
			indexName = append([]byte(nil), br.TPM2B()...)
			digest := append([]byte(nil), br.TPM2B()...)
			if br.Err() != nil || br.Remaining() != 0 {
				t.Fatalf("NV_DIGEST body malformed: err=%v left=%d", br.Err(), br.Remaining())
			}
			if !bytes.Equal(indexName, nvName(n)) {
				t.Fatalf("digest indexName %x, want %x", indexName, nvName(n))
			}
			if !bytes.Equal(digest, tpmalg.Digest(tpm2.TPMAlgSHA256, payload)) {
				t.Fatalf("nvDigest %x, want SHA-256 of the whole index", digest)
			}
			nvCertTestVerifySignature(t, signer, attest, sig, tpm2.TPMAlgSHA256)
		})
	}
}

func TestNVCertifyDigestUsesSigningHash(t *testing.T) {
	s := nvCertTestOpen(t, false, "nv-certify-digest-hash")
	signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplateHash(tpm2.TPMAlgRSA, tpm2.TPMAlgSHA384))
	attr := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true}
	payload := []byte("digest uses the signing hash, not the NV NameAlg")
	idx := tpm2.TPMHandle(0x01500105)
	n := nvCertTestDefine(t, s, idx, attr, uint16(len(payload)), payload)
	if n.Public.NameAlg == tpm2.TPMAlgSHA384 {
		t.Fatal("test index NameAlg unexpectedly matches the signing hash")
	}
	resp, err := nvCertTestRun(s, signer.Handle, tpm2.TPMRHOwner, idx,
		nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 0, 0), nil)
	if err != nil {
		t.Fatalf("digest NV_Certify: %v", err)
	}
	typ, _, _, body, attest, sig := nvCertTestParseAttest(t, resp)
	if typ != tpm2.TPMSTAttestNVDigest {
		t.Fatalf("type = 0x%x, want TPM_ST_ATTEST_NV_DIGEST", uint16(typ))
	}
	br := wire.NewReader(body)
	indexName := append([]byte(nil), br.TPM2B()...)
	digest := append([]byte(nil), br.TPM2B()...)
	if br.Err() != nil || br.Remaining() != 0 {
		t.Fatalf("body malformed: err=%v left=%d", br.Err(), br.Remaining())
	}
	if !bytes.Equal(indexName, nvName(n)) {
		t.Fatalf("indexName %x, want %x", indexName, nvName(n))
	}
	want := tpmalg.Digest(tpm2.TPMAlgSHA384, payload)
	if len(digest) != 48 || !bytes.Equal(digest, want) {
		t.Fatalf("nvDigest len/data = %d/%x, want 48/%x", len(digest), digest, want)
	}
	nvCertTestVerifySignature(t, signer, attest, sig, tpm2.TPMAlgSHA384)
}

func TestNVCertifyQualifiedSigner(t *testing.T) {
	s := nvCertTestOpen(t, true, "nv-certify-qualified")
	signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	if len(signer.QualifiedName) == 0 || bytes.Equal(signer.QualifiedName, signer.Name) {
		t.Fatalf("platform signer qualified name %x is not distinct from name %x", signer.QualifiedName, signer.Name)
	}
	attr := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true}
	payload := []byte("qualified payload")
	idx := tpm2.TPMHandle(0x01500110)
	n := nvCertTestDefine(t, s, idx, attr, uint16(len(payload)), payload)

	resp, err := nvCertTestRun(s, signer.Handle, tpm2.TPMRHOwner, idx,
		nvCertTestParams([]byte("qn"), tpm2.TPMAlgNull, 0, uint16(len(payload)), 0), nil)
	if err != nil {
		t.Fatalf("NV_Certify: %v", err)
	}
	typ, signerName, _, body, attest, sig := nvCertTestParseAttest(t, resp)
	if typ != tpm2.TPMSTAttestNV {
		t.Fatalf("type = 0x%x, want TPM_ST_ATTEST_NV", uint16(typ))
	}
	if !bytes.Equal(signerName, signer.QualifiedName) {
		t.Fatalf("qualifiedSigner %x, want signer qualified name %x", signerName, signer.QualifiedName)
	}
	br := wire.NewReader(body)
	indexName := append([]byte(nil), br.TPM2B()...)
	_ = br.U16()
	contents := append([]byte(nil), br.TPM2B()...)
	if br.Err() != nil || br.Remaining() != 0 {
		t.Fatalf("body malformed: err=%v left=%d", br.Err(), br.Remaining())
	}
	if !bytes.Equal(indexName, nvName(n)) {
		t.Fatalf("indexName %x, want ordinary NV name %x", indexName, nvName(n))
	}
	if !bytes.Equal(contents, payload) {
		t.Fatalf("contents %x, want %x", contents, payload)
	}
	nvCertTestVerifySignature(t, signer, attest, sig, tpm2.TPMAlgSHA256)
}

func TestNVCertifyGuards(t *testing.T) {
	s := nvCertTestOpen(t, false, "nv-certify-guards")
	signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	storage := nvCertTestCreatePrimary(t, s, tpm2.RSAEKTemplate)

	const (
		okIndex      = tpm2.TPMHandle(0x01500200)
		strictIndex  = tpm2.TPMHandle(0x01500201)
		emptyIndex   = tpm2.TPMHandle(0x01500202)
		bigIndex     = tpm2.TPMHandle(0x01500203)
		missingIndex = tpm2.TPMHandle(0x015002ff)
	)
	payload := []byte("0123456789abcdef")
	readWrite := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true}
	nvCertTestDefine(t, s, okIndex, readWrite, uint16(len(payload)), payload)
	// Owner may write, which must not grant read authorization.
	nvCertTestDefine(t, s, strictIndex,
		tpm2.TPMANV{OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		uint16(len(payload)), payload)
	nvCertTestDefine(t, s, emptyIndex, readWrite, uint16(len(payload)), nil)
	nvCertTestDefine(t, s, bigIndex, readWrite, 2048, []byte{7})

	valid := func() []byte {
		return nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 1, 0)
	}
	cases := []struct {
		name              string
		signer, auth, idx tpm2.TPMHandle
		params            []byte
		want              tpm2.TPMRC
	}{
		{
			"null sign handle", tpm2.TPMRHNull, tpm2.TPMRHOwner, okIndex, valid(),
			rcOf(wire.HandleError(tpm2.TPMRCHandle, 1)),
		},
		{
			"non-signing signer", storage.Handle, tpm2.TPMRHOwner, okIndex, valid(),
			rcOf(wire.HandleError(tpm2.TPMRCKey, 1)),
		},
		{
			"undefined NV index", signer.Handle, tpm2.TPMRHOwner, missingIndex, valid(),
			rcOf(wire.HandleError(tpm2.TPMRCHandle, 3)),
		},
		{
			"owner write is not read authorization", signer.Handle, tpm2.TPMRHOwner, strictIndex, valid(),
			rcOf(wire.Errorf(tpm2.TPMRCNVAuthorization, "")),
		},
		{
			"uninitialized index", signer.Handle, tpm2.TPMRHOwner, emptyIndex, valid(),
			rcOf(wire.Errorf(tpm2.TPMRCNVUninitialized, "")),
		},
		{
			"uninitialized digest index", signer.Handle, tpm2.TPMRHOwner, emptyIndex,
			nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 0, 0),
			rcOf(wire.Errorf(tpm2.TPMRCNVUninitialized, "")),
		},
		{
			"size over buffer", signer.Handle, tpm2.TPMRHOwner, bigIndex,
			nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 1025, 0),
			rcOf(wire.ParamError(tpm2.TPMRCValue, 3)),
		},
		{
			"offset past end", signer.Handle, tpm2.TPMRHOwner, okIndex,
			nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 1, uint16(len(payload)+1)),
			tpm2.TPMRCNVRange,
		},
		{
			"offset at end", signer.Handle, tpm2.TPMRHOwner, okIndex,
			nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 1, uint16(len(payload))),
			rcOf(wire.Errorf(tpm2.TPMRCNVRange, "")),
		},
		{
			"span past end", signer.Handle, tpm2.TPMRHOwner, okIndex,
			nvCertTestParams(nil, tpm2.TPMAlgNull, 0, 4, 14),
			rcOf(wire.Errorf(tpm2.TPMRCNVRange, "")),
		},
		{
			"scheme mismatch", signer.Handle, tpm2.TPMRHOwner, okIndex,
			nvCertTestParams(nil, tpm2.TPMAlgECDSA, tpm2.TPMAlgSHA384, 1, 0),
			rcOf(wire.ParamError(tpm2.TPMRCScheme, 2)),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := nvCertTestRun(s, tc.signer, tc.auth, tc.idx, tc.params, nil)
			if err == nil {
				t.Fatalf("NV_Certify succeeded, want TPM_RC 0x%x", uint32(tc.want))
			}
			if got := rcOf(err); got != tc.want {
				t.Fatalf("NV_Certify RC = 0x%x, want 0x%x", uint32(got), uint32(tc.want))
			}
		})
	}

	// The index's own AuthRead authorization is accepted.
	resp, err := nvCertTestRun(s, signer.Handle, strictIndex, strictIndex, valid(), nil)
	if err != nil {
		t.Fatalf("NV_Certify authorized by the index itself: %v", err)
	}
	_, _, _, body, attest, sig := nvCertTestParseAttest(t, resp)
	br := wire.NewReader(body)
	_ = br.TPM2B()
	_ = br.U16()
	contents := append([]byte(nil), br.TPM2B()...)
	if br.Err() != nil || br.Remaining() != 0 || !bytes.Equal(contents, payload[:1]) {
		t.Fatalf("index-authorized contents %x (err=%v left=%d), want %x", contents, br.Err(), br.Remaining(), payload[:1])
	}
	nvCertTestVerifySignature(t, signer, attest, sig, tpm2.TPMAlgSHA256)
}

func TestNVCertifyUsesNVView(t *testing.T) {
	s := nvCertTestOpen(t, false, "nv-certify-view")
	signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	const ekIndex = tpm2.TPMHandle(0x01C00002)
	original := s.device.nv.lookup(ekIndex)
	if original == nil {
		t.Fatal("EK certificate NV index is missing")
	}
	substitute := []byte("substitute-certificate-body")
	resp, err := nvCertTestRun(s, signer.Handle, tpm2.TPMRHOwner, ekIndex,
		nvCertTestParams([]byte("sub"), tpm2.TPMAlgNull, 0, 8, 1), substitute)
	if err != nil {
		t.Fatalf("NV_Certify substituted view: %v", err)
	}
	typ, _, _, body, _, _ := nvCertTestParseAttest(t, resp)
	if typ != tpm2.TPMSTAttestNV {
		t.Fatalf("type = 0x%x, want TPM_ST_ATTEST_NV", uint16(typ))
	}
	br := wire.NewReader(body)
	indexName := append([]byte(nil), br.TPM2B()...)
	offset := br.U16()
	contents := append([]byte(nil), br.TPM2B()...)
	if br.Err() != nil || br.Remaining() != 0 {
		t.Fatalf("body malformed: err=%v left=%d", br.Err(), br.Remaining())
	}
	pub := *original.Public
	pub.DataSize = uint16(len(substitute))
	wantName := nvName(&nvArea{Public: &pub})
	if !bytes.Equal(indexName, wantName) {
		t.Fatalf("substituted indexName %x, want %x", indexName, wantName)
	}
	if offset != 1 || !bytes.Equal(contents, substitute[1:9]) {
		t.Fatalf("substituted offset/contents = %d/%x, want 1/%x", offset, contents, substitute[1:9])
	}
	// The stored area is untouched by the command-local view.
	if !bytes.Equal(original.Data, s.device.nv.lookup(ekIndex).Data) || original.Public.DataSize != uint16(len(original.Data)) {
		t.Fatal("NV_Certify modified the stored NV area")
	}
}
