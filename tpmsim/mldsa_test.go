package tpmsim

import (
	"bytes"
	"crypto/sha512"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func TestMLDSAAttestations(t *testing.T) {
	s, err := NewBuilder().WithMLDSA().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	k := ak.ObjectHandle
	pub, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	challenge := []byte("statement challenge")
	var params wire.Writer
	params.TPM2B(challenge)
	params.U16(uint16(tpm2.TPMAlgNull))
	var creation wire.Writer
	creation.TPM2B(challenge)
	creation.TPM2B(ak.CreationHash.Buffer)
	creation.U16(uint16(mldsa65.Algorithm))
	creation.Raw(tpm2.Marshal(ak.CreationTicket))
	audit, err := s.addSession(tpm2.TPMSEHMAC, tpm2.TPMAlgSHA256, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	audit.Audit = sessionAudit{Active: true, Digest: bytes.Repeat([]byte{9}, 32)}
	idx := tpm2.TPMHandle(0x01500100)
	data := bytes.Repeat([]byte{7}, 1024)
	n := nvCertTestDefine(t, s, idx, tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true}, 1024, data)
	nvHandles := []tpm2.TPMHandle{k, tpm2.TPMRHOwner, idx}
	nv := func(size uint16) []byte { return nvCertTestParams(challenge, tpm2.TPMAlgNull, 0, size, 0) }
	// A missing signing key distinguishes a call to signMessage from a
	// size refusal. An in-range request must still reach the signing boundary.
	signer := s.lookupObject(k)
	private := signer.Priv
	signer.Priv = nil
	if r := commandAuditCall(t, s, tpm2.TPMCCNVCertify, nvHandles, 2, nv(1)); r.rc != uint32(tpm2.TPMRCKey) {
		t.Fatalf("signing control rc=%#x", r.rc)
	}
	if r := commandAuditCall(t, s, tpm2.TPMCCNVCertify, nvHandles, 2, nv(1025)); r.rc != uint32(tpm2.TPMRCNVRange) {
		t.Fatalf("range must precede capacity rc=%#x", r.rc)
	}
	over := commandAuditCall(t, s, tpm2.TPMCCNVCertify, nvHandles, 2, nv(1024))
	signer.Priv = private
	if over.rc != 0x3d5 {
		t.Fatalf("oversized NV certification rc=%#x", over.rc)
	}
	privacy := []tpm2.TPMHandle{tpm2.TPMRHEndorsement, k}
	for _, tc := range []struct {
		cc       tpm2.TPMCC
		handles  []tpm2.TPMHandle
		sessions int
		params   []byte
		typ      tpm2.TPMST
	}{
		{tpm2.TPMCCCertify, []tpm2.TPMHandle{k, k}, 2, params.Bytes(), tpm2.TPMSTAttestCertify},
		{tpm2.TPMCCCertifyCreation, []tpm2.TPMHandle{k, k}, 1, creation.Bytes(), tpm2.TPMSTAttestCreation},
		{tpm2.TPMCCGetTime, privacy, 2, params.Bytes(), tpm2.TPMSTAttestTime},
		{tpm2.TPMCCGetCommandAuditDigest, privacy, 2, params.Bytes(), tpm2.TPMSTAttestCommandAudit},
		{tpm2.TPMCCGetSessionAuditDigest, []tpm2.TPMHandle{tpm2.TPMRHEndorsement, k, audit.Handle}, 2, params.Bytes(), tpm2.TPMSTAttestSessionAudit},
		{tpm2.TPMCCNVCertify, nvHandles, 2, nv(0), tpm2.TPMSTAttestNVDigest},
		{tpm2.TPMCCNVCertify, nvHandles, 2, nv(512), tpm2.TPMSTAttestNV},
	} {
		t.Run(commandName(tc.cc), func(t *testing.T) {
			r := commandAuditCall(t, s, tc.cc, tc.handles, tc.sessions, tc.params)
			if r.rc != 0 {
				t.Fatalf("rc=%#x", r.rc)
			}
			raw, sig, err := mldsa65.ParseAttestation(r.body)
			if err != nil || pub.Verify(raw, sig) != nil {
				t.Fatal("invalid signature", err)
			}
			typ, signer, nonce, body, _, _ := nvCertTestParseAttest(t, r.body)
			if typ != tc.typ || !bytes.Equal(signer, s.lookupObject(k).QualifiedName) || !bytes.Equal(nonce, challenge) {
				t.Fatal("wrong attestation")
			}
			b := wire.NewReader(body)
			switch typ {
			case tpm2.TPMSTAttestNVDigest:
				digest := sha512.Sum384(data)
				if !bytes.Equal(b.TPM2B(), nvName(n)) || !bytes.Equal(b.TPM2B(), digest[:]) {
					t.Fatal("wrong NV digest")
				}
			case tpm2.TPMSTAttestNV:
				if !bytes.Equal(b.TPM2B(), nvName(n)) || b.U16() != 0 || !bytes.Equal(b.TPM2B(), data[:512]) {
					t.Fatal("wrong NV data")
				}
			case tpm2.TPMSTAttestCreation:
				if !bytes.Equal(b.TPM2B(), ak.Name.Buffer) || !bytes.Equal(b.TPM2B(), ak.CreationHash.Buffer) {
					t.Fatal("wrong creation evidence")
				}
			case tpm2.TPMSTAttestCertify:
				if !bytes.Equal(b.TPM2B(), ak.Name.Buffer) || !bytes.Equal(b.TPM2B(), signer) {
					t.Fatal("wrong certified key")
				}
			}
		})
	}
}

func TestMLDSARefusals(t *testing.T) {
	s, err := NewBuilder().WithMLDSA().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()
	for _, tc := range []struct {
		set, mu byte
		want    uint32
	}{{2, 0, 0}, {1, 0, 0x1c4}, {2, 1, 0x1eb}, {2, 2, 0x1c4}} {
		r := commandAuditCall(t, s, tpm2.TPMCCTestParms, nil, 0, []byte{0, 0xa1, 0, tc.set, tc.mu})
		if r.rc != tc.want {
			t.Fatalf("TestParms %+v got %#x", tc, r.rc)
		}
	}
	tpl := mldsa65.Template()
	raw := tpl.TPM2B()
	ext := bytes.Clone(raw.Bytes())
	ext[12] = 1
	create := func(area tpm2.TPM2BPublic, want tpm2.TPMRC) {
		t.Helper()
		_, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: area}).Execute(tr)
		if rc, ok := err.(tpm2.TPMRC); !ok || rc != want {
			t.Fatalf("create got %v, want %#x", err, uint32(want))
		}
	}
	create(tpm2.BytesAs2B[tpm2.TPMTPublic](ext), 0x2eb)
	tpl.ObjectAttributes.Decrypt = true
	create(tpl.TPM2B(), 0x2c2)
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: raw}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	h := ak.ObjectHandle
	key := tpm2.NamedHandle{Handle: h, Name: ak.Name}
	badScheme := []byte{0, 0, 0, 0x18, 0, 0x0b, 0, 0, 0, 0}
	if r := commandAuditCall(t, s, tpm2.TPMCCQuote, []tpm2.TPMHandle{h}, 1, badScheme); r.rc != 0x2d2 {
		t.Fatalf("wrong scheme rc=%#x", r.rc)
	}
	var creation wire.Writer
	creation.TPM2B(nil)
	creation.TPM2B(ak.CreationHash.Buffer)
	creation.U16(uint16(tpm2.TPMAlgECDSA))
	creation.U16(uint16(tpm2.TPMAlgSHA256))
	creation.Raw(tpm2.Marshal(ak.CreationTicket))
	if got := commandAuditCall(t, s, tpm2.TPMCCCertifyCreation, []tpm2.TPMHandle{h, h}, 1, creation.Bytes()); got.rc != 0x3d2 {
		t.Fatalf("CertifyCreation scheme at parameter 3: %#x", got.rc)
	}
	_, err = (tpm2.Sign{KeyHandle: key, Digest: tpm2.TPM2BDigest{Buffer: make([]byte, 48)}, Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull}}).Execute(tr)
	if err != tpm2.TPMRC(0x2d2) {
		t.Fatalf("digest signing got %v", err)
	}
	extKey, err := (tpm2.LoadExternal{Hierarchy: tpm2.TPMRHNull, InPublic: ak.OutPublic}).Execute(tr)
	if err != nil || !bytes.Equal(extKey.Name.Buffer, ak.Name.Buffer) {
		t.Fatal("external name mismatch", err)
	}
	_, _, err = mldsa65.Quote(tr, tpm2.NamedHandle{Handle: extKey.ObjectHandle, Name: extKey.Name}, nil, nil, tpm2.TPMLPCRSelection{})
	if err != tpm2.TPMRC(0x182) {
		t.Fatalf("external key signed: %v", err)
	}
	if _, _, err := mldsa65.Quote(tr, key, nil, nil, tpm2.TPMLPCRSelection{}); err != nil {
		t.Fatal(err)
	}
	img, err := encodeObject(s.lookupObject(h))
	if err != nil {
		t.Fatal(err)
	}
	img.Key[0] ^= 1
	if _, err := decodeObject(img); err == nil {
		t.Fatal("accepted inconsistent seed")
	}
}
