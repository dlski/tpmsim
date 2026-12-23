package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func openQualifiedTestTPM(t *testing.T, platform bool, seed string) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().With(tpmsim.WithSeed([]byte(seed)))
	if platform {
		b.Profile(tpmsim.DefaultProfile().WithPlatformCommands())
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func qnTestHash(t *testing.T, alg tpm2.TPMAlgID, parts ...[]byte) []byte {
	t.Helper()
	var data []byte
	for _, p := range parts {
		data = append(data, p...)
	}
	switch alg {
	case tpm2.TPMAlgSHA256:
		sum := sha256.Sum256(data)
		return sum[:]
	case tpm2.TPMAlgSHA384:
		sum := sha512.Sum384(data)
		return sum[:]
	default:
		t.Fatalf("test helper does not implement hash algorithm %#x", uint16(alg))
		return nil
	}
}

func qnTestWithAlg(t *testing.T, alg tpm2.TPMAlgID, digest []byte) []byte {
	t.Helper()
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(alg))
	return append(hdr[:], digest...)
}

func qnTestObjectName(t *testing.T, pub *tpm2.TPMTPublic) []byte {
	t.Helper()
	return qnTestWithAlg(t, pub.NameAlg, qnTestHash(t, pub.NameAlg, tpm2.Marshal(*pub)))
}

func qnTestQualifiedName(t *testing.T, alg tpm2.TPMAlgID, parentQN, name []byte) []byte {
	t.Helper()
	return qnTestWithAlg(t, alg, qnTestHash(t, alg, parentQN, name))
}

func qnTestHandle(h tpm2.TPMHandle) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(h))
	return b[:]
}

type qnTestReader struct {
	t   *testing.T
	b   []byte
	off int
}

func (r *qnTestReader) take(n int) []byte {
	r.t.Helper()
	if n < 0 || r.off+n > len(r.b) {
		r.t.Fatalf("truncated creation data at offset %d", r.off)
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *qnTestReader) u8() int  { return int(r.take(1)[0]) }
func (r *qnTestReader) u16() int { return int(binary.BigEndian.Uint16(r.take(2))) }
func (r *qnTestReader) u32() int { return int(binary.BigEndian.Uint32(r.take(4))) }
func (r *qnTestReader) b2() []byte {
	n := r.u16()
	return append([]byte(nil), r.take(n)...)
}

// qnTestCreationDataParents extracts parentName and parentQualifiedName from a
// marshalled TPM2B_CREATION_DATA without using package internals.
func qnTestCreationDataParents(t *testing.T, marshalled []byte) (parentName, parentQN []byte) {
	t.Helper()
	if len(marshalled) < 2 {
		t.Fatalf("creation data is too short: %d bytes", len(marshalled))
	}
	n := int(binary.BigEndian.Uint16(marshalled[:2]))
	if n != len(marshalled)-2 {
		t.Fatalf("creation data size %d, have %d bytes", n, len(marshalled)-2)
	}
	r := &qnTestReader{t: t, b: marshalled[2:]}
	selections := r.u32()
	for i := 0; i < selections; i++ {
		_ = r.u16()
		_ = r.take(r.u8())
	}
	_ = r.b2() // pcrDigest
	_ = r.u8() // locality
	_ = r.u16()
	parentName = r.b2()
	parentQN = r.b2()
	_ = r.b2() // outsideInfo
	return parentName, parentQN
}

func TestQualifiedNameDefaultProfileUnchanged(t *testing.T) {
	s := openQualifiedTestTPM(t, false, "qn-default")
	tr := s.Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	named := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}

	rp, err := (tpm2.ReadPublic{ObjectHandle: ak.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic: %v", err)
	}
	if !bytes.Equal(rp.Name.Buffer, ak.Name.Buffer) {
		t.Fatalf("ReadPublic name %x, want %x", rp.Name.Buffer, ak.Name.Buffer)
	}
	if len(rp.QualifiedName.Buffer) != 0 {
		t.Fatalf("default ReadPublic qualifiedName %x, want empty", rp.QualifiedName.Buffer)
	}

	qr, err := (tpm2.Quote{
		SignHandle:     named,
		QualifyingData: tpm2.TPM2BData{Buffer: []byte("default-quote")},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](tpm2.Marshal(qr.Quoted)[2:])
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	if !bytes.Equal(at.QualifiedSigner.Buffer, ak.Name.Buffer) {
		t.Fatalf("default Quote qualifiedSigner %x, want the ordinary name %x", at.QualifiedSigner.Buffer, ak.Name.Buffer)
	}

	cr, err := (tpm2.Certify{
		ObjectHandle: named,
		SignHandle:   named,
		InScheme:     tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	ca, err := tpm2.Unmarshal[tpm2.TPMSAttest](tpm2.Marshal(cr.CertifyInfo)[2:])
	if err != nil {
		t.Fatalf("certify TPMS_ATTEST: %v", err)
	}
	ci, err := ca.Attested.Certify()
	if err != nil {
		t.Fatalf("certify info: %v", err)
	}
	if !bytes.Equal(ca.QualifiedSigner.Buffer, ak.Name.Buffer) {
		t.Fatalf("default Certify qualifiedSigner %x, want the ordinary name %x", ca.QualifiedSigner.Buffer, ak.Name.Buffer)
	}
	if !bytes.Equal(ci.Name.Buffer, ak.Name.Buffer) {
		t.Fatalf("default Certify name %x, want the ordinary name %x", ci.Name.Buffer, ak.Name.Buffer)
	}
	if len(ci.QualifiedName.Buffer) != 0 {
		t.Fatalf("default Certify qualifiedName %x, want empty", ci.QualifiedName.Buffer)
	}
}

func TestQualifiedNamePrimary(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
	}{
		{"sha256", tpm2.TPMAlgSHA256},
		{"sha384", tpm2.TPMAlgSHA384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openQualifiedTestTPM(t, true, "qn-primary-"+tc.name)
			tr := s.Transport()
			tmpl := akTemplate(tpm2.TPMAlgECC)
			tmpl.NameAlg = tc.alg
			p := createPrimary(t, tr, tpm2.TPMRHEndorsement, tmpl)
			pub, err := p.OutPublic.Contents()
			if err != nil {
				t.Fatalf("OutPublic: %v", err)
			}
			wantName := qnTestObjectName(t, pub)
			wantQN := qnTestQualifiedName(t, tc.alg, qnTestHandle(tpm2.TPMRHEndorsement), wantName)
			if !bytes.Equal(p.Name.Buffer, wantName) {
				t.Fatalf("CreatePrimary name %x, want %x", p.Name.Buffer, wantName)
			}

			rp, err := (tpm2.ReadPublic{ObjectHandle: p.ObjectHandle}).Execute(tr)
			if err != nil {
				t.Fatalf("ReadPublic: %v", err)
			}
			if !bytes.Equal(rp.Name.Buffer, wantName) {
				t.Fatalf("ReadPublic name %x, want %x", rp.Name.Buffer, wantName)
			}
			if !bytes.Equal(rp.QualifiedName.Buffer, wantQN) {
				t.Fatalf("ReadPublic qualifiedName %x, want %x", rp.QualifiedName.Buffer, wantQN)
			}

			parentName, parentQN := qnTestCreationDataParents(t, tpm2.Marshal(p.CreationData))
			hier := qnTestHandle(tpm2.TPMRHEndorsement)
			if !bytes.Equal(parentName, hier) || !bytes.Equal(parentQN, hier) {
				t.Fatalf("primary creation data parentName/parentQN = %x/%x, want %x/%x",
					parentName, parentQN, hier, hier)
			}
		})
	}
}

func TestQualifiedNameChildAndRetention(t *testing.T) {
	s := openQualifiedTestTPM(t, true, "qn-child")
	tr := s.Transport()
	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	srkPub, err := srk.OutPublic.Contents()
	if err != nil {
		t.Fatalf("SRK OutPublic: %v", err)
	}
	srkName := qnTestObjectName(t, srkPub)
	srkQN := qnTestQualifiedName(t, srkPub.NameAlg, qnTestHandle(tpm2.TPMRHOwner), srkName)
	srkNamed := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}

	cr, err := (tpm2.Create{
		ParentHandle: srkNamed,
		InPublic:     tpm2.New2B(signTemplate(tpm2.TPMAlgECC)),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	childPub, err := cr.OutPublic.Contents()
	if err != nil {
		t.Fatalf("child OutPublic: %v", err)
	}
	childName := qnTestObjectName(t, childPub)
	childQN := qnTestQualifiedName(t, childPub.NameAlg, srkQN, childName)

	parentName, parentQN := qnTestCreationDataParents(t, tpm2.Marshal(cr.CreationData))
	if !bytes.Equal(parentName, srkName) {
		t.Fatalf("create creation data parentName %x, want %x", parentName, srkName)
	}
	if !bytes.Equal(parentQN, srkQN) {
		t.Fatalf("create creation data parentQualifiedName %x, want %x", parentQN, srkQN)
	}

	lr, err := (tpm2.Load{
		ParentHandle: srkNamed,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(lr.Name.Buffer, childName) {
		t.Fatalf("Load name %x, want %x", lr.Name.Buffer, childName)
	}
	rp, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic child: %v", err)
	}
	if !bytes.Equal(rp.Name.Buffer, childName) || !bytes.Equal(rp.QualifiedName.Buffer, childQN) {
		t.Fatalf("child ReadPublic name/QN = %x/%x, want %x/%x",
			rp.Name.Buffer, rp.QualifiedName.Buffer, childName, childQN)
	}

	// The child retains its own QN after its parent is flushed and the parent
	// handle is reused by a different primary object.
	if _, err := (tpm2.FlushContext{FlushHandle: srk.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext parent: %v", err)
	}
	replacement := createPrimary(t, tr, tpm2.TPMRHOwner, akTemplate(tpm2.TPMAlgECC))
	if replacement.ObjectHandle != srk.ObjectHandle {
		t.Fatalf("replacement handle %#x, want reused %#x", replacement.ObjectHandle, srk.ObjectHandle)
	}
	after, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic child after parent flush: %v", err)
	}
	if !bytes.Equal(after.Name.Buffer, childName) || !bytes.Equal(after.QualifiedName.Buffer, childQN) {
		t.Fatalf("child after parent flush name/QN = %x/%x, want %x/%x",
			after.Name.Buffer, after.QualifiedName.Buffer, childName, childQN)
	}
}

func TestQualifiedNameQuoteAndCertify(t *testing.T) {
	s := openQualifiedTestTPM(t, true, "qn-attest")
	tr := s.Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	akPub, err := ak.OutPublic.Contents()
	if err != nil {
		t.Fatalf("AK OutPublic: %v", err)
	}
	akName := qnTestObjectName(t, akPub)
	akQN := qnTestQualifiedName(t, akPub.NameAlg, qnTestHandle(tpm2.TPMRHEndorsement), akName)

	target := createPrimary(t, tr, tpm2.TPMRHOwner, akTemplate(tpm2.TPMAlgRSA))
	targetPub, err := target.OutPublic.Contents()
	if err != nil {
		t.Fatalf("target OutPublic: %v", err)
	}
	targetName := qnTestObjectName(t, targetPub)
	targetQN := qnTestQualifiedName(t, targetPub.NameAlg, qnTestHandle(tpm2.TPMRHOwner), targetName)

	akNamed := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	qr, err := (tpm2.Quote{
		SignHandle:     akNamed,
		QualifyingData: tpm2.TPM2BData{Buffer: []byte("qualified-quote")},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](tpm2.Marshal(qr.Quoted)[2:])
	if err != nil {
		t.Fatalf("quote TPMS_ATTEST: %v", err)
	}
	if !bytes.Equal(at.QualifiedSigner.Buffer, akQN) {
		t.Fatalf("Quote qualifiedSigner %x, want AK QN %x", at.QualifiedSigner.Buffer, akQN)
	}

	cr, err := (tpm2.Certify{
		ObjectHandle:   tpm2.NamedHandle{Handle: target.ObjectHandle, Name: target.Name},
		SignHandle:     akNamed,
		QualifyingData: tpm2.TPM2BData{Buffer: []byte("qualified-certify")},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	ca, err := tpm2.Unmarshal[tpm2.TPMSAttest](tpm2.Marshal(cr.CertifyInfo)[2:])
	if err != nil {
		t.Fatalf("certify TPMS_ATTEST: %v", err)
	}
	ci, err := ca.Attested.Certify()
	if err != nil {
		t.Fatalf("certify info: %v", err)
	}
	if !bytes.Equal(ca.QualifiedSigner.Buffer, akQN) {
		t.Fatalf("Certify qualifiedSigner %x, want AK QN %x", ca.QualifiedSigner.Buffer, akQN)
	}
	if !bytes.Equal(ci.Name.Buffer, targetName) {
		t.Fatalf("Certify name %x, want ordinary name %x", ci.Name.Buffer, targetName)
	}
	if !bytes.Equal(ci.QualifiedName.Buffer, targetQN) {
		t.Fatalf("Certify qualifiedName %x, want target QN %x", ci.QualifiedName.Buffer, targetQN)
	}

	// Ordinary Names remain intact in ReadPublic while the qualified names are
	// reported separately.
	for _, tc := range []struct {
		what     string
		handle   tpm2.TPMHandle
		wantName []byte
		wantQN   []byte
	}{
		{"AK", ak.ObjectHandle, akName, akQN},
		{"target", target.ObjectHandle, targetName, targetQN},
	} {
		rp, err := (tpm2.ReadPublic{ObjectHandle: tc.handle}).Execute(tr)
		if err != nil {
			t.Fatalf("ReadPublic %s: %v", tc.what, err)
		}
		if !bytes.Equal(rp.Name.Buffer, tc.wantName) || !bytes.Equal(rp.QualifiedName.Buffer, tc.wantQN) {
			t.Fatalf("%s ReadPublic name/QN = %x/%x, want %x/%x",
				tc.what, rp.Name.Buffer, rp.QualifiedName.Buffer, tc.wantName, tc.wantQN)
		}
	}
}
