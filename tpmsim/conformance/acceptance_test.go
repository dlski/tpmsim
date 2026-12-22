package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"example.org/tpmsim"
	"example.org/tpmsim/tpmsimtest"
	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// ---------- helpers ----------

func newTPM(t testing.TB, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	return tpmsimtest.New(t, opts...)
}

func ekPubArea(t testing.TB, tr transport.TPM, tmpl tpm2.TPMTPublic) *tpm2.TPMTPublic {
	t.Helper()
	r, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tmpl),
	}.Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary(EK): %v", err)
	}
	pub, err := r.OutPublic.Contents()
	if err != nil {
		t.Fatalf("OutPublic.Contents: %v", err)
	}
	return pub
}

// akTemplate is a restricted signing key suitable for TPM2_Certify and TPM2_Quote.
func akTemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	attrs := tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		Restricted:          true,
		SignEncrypt:         true,
	}
	switch alg {
	case tpm2.TPMAlgRSA:
		return tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgRSA,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				KeyBits: 2048,
				Scheme: tpm2.TPMTRSAScheme{
					Scheme:  tpm2.TPMAlgRSASSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
				},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
		}
	default:
		return tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgECC,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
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
}

// signTemplate is an unrestricted signing key.
func signTemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	p := akTemplate(alg)
	p.ObjectAttributes.Restricted = false
	return p
}

func createPrimary(t testing.TB, tr transport.TPM, hier tpm2.TPMHandle, tmpl tpm2.TPMTPublic) *tpm2.CreatePrimaryResponse {
	t.Helper()
	r, err := tpm2.CreatePrimary{PrimaryHandle: hier, InPublic: tpm2.New2B(tmpl)}.Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	return r
}

// ---------- acceptance tests ----------

// TestTransportWithGoTPM runs every required command through Transport with
// go-tpm's typed commands.
func TestTransportWithGoTPM(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()

	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); !errors.Is(err, tpm2.TPMRCInitialize) {
		t.Fatalf("Startup on a started TPM: got %v, want TPM_RC_INITIALIZE", err)
	}
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
	if _, err := (tpm2.ReadPublic{ObjectHandle: ek.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("ReadPublic: %v", err)
	}

	// Hash, StartAuthSession, PolicySecret, PolicyGetDigest.
	h, err := tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}.Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	sess, err := tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA256,
	}.Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	if _, err := (tpm2.PolicySecret{
		AuthHandle:    tpm2.TPMRHEndorsement,
		PolicySession: sess.SessionHandle,
	}).Execute(tr); err != nil {
		t.Fatalf("PolicySecret: %v", err)
	}
	pd, err := tpm2.PolicyGetDigest{PolicySession: sess.SessionHandle}.Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	if !bytes.Equal(pd.PolicyDigest.Buffer, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
		t.Fatalf("policy digest %x, want the EK authPolicy", pd.PolicyDigest.Buffer)
	}

	// Sign with the hashcheck ticket from Hash.
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	restricted := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgRSA))
	signKey := tpm2.NamedHandle{Handle: restricted.ObjectHandle, Name: restricted.Name}
	if _, err := (tpm2.Sign{
		KeyHandle:  signKey,
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr); err != nil {
		t.Fatalf("Sign with a valid ticket: %v", err)
	}

	// PCR extend and read.
	if _, err := (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(0), Digests: tpm2.TPMLDigestValues{
		Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32)}},
	}}).Execute(tr); err != nil {
		t.Fatalf("PCR_Extend: %v", err)
	}
	if _, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0xff, 0xff, 0xff}},
	}}}).Execute(tr); err != nil {
		t.Fatalf("PCR_Read: %v", err)
	}

	// Quote and Certify.
	akNamed := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	quote, err := tpm2.Quote{
		SignHandle:     akNamed,
		QualifyingData: tpm2.TPM2BData{Buffer: []byte("nonce")},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}.Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	if len(tpm2.Marshal(quote.Quoted)) == 0 {
		t.Fatal("Quote returned an empty response")
	}
	if _, err := (tpm2.Certify{
		ObjectHandle: akNamed,
		SignHandle:   akNamed,
		InScheme:     tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr); err != nil {
		t.Fatalf("Certify: %v", err)
	}

	// NV define, write, read, read public, undefine.
	idx := tpm2.TPMHandle(0x01500010)
	nvpub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   64,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(nvpub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := tpm2.NVReadPublic{NVIndex: idx}.Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("nv")}}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 2}).Execute(tr); err != nil {
		t.Fatalf("NV_Read: %v", err)
	}
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: named}).Execute(tr); err != nil {
		t.Fatalf("NV_UndefineSpace: %v", err)
	}

	// Flush, capability, DA reset.
	if _, err := (tpm2.FlushContext{FlushHandle: ek.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	if _, err := (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTPCR), PropertyCount: 8}).Execute(tr); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	dalr := []byte{
		0x80, 0x02, 0, 0, 0, 0x1b, 0, 0, 1, 0x39,
		0x40, 0, 0, 0x0a,
		0, 0, 0, 0x09, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0,
	}
	if out, err := tr.Send(dalr); err != nil || binary.BigEndian.Uint32(out[6:10]) != 0 {
		t.Fatalf("DictionaryAttackLockReset: %v %x", err, out)
	}
}

// TestRWFraming checks the raw framing rules.
func TestRWFraming(t *testing.T) {
	s := newTPM(t)
	rw := s.RW()
	startup := []byte{0x80, 0x01, 0, 0, 0, 0x0c, 0, 0, 1, 0x44, 0, 0}
	got := make([]byte, 64)
	n, err := rw.Write(startup)
	if err != nil || n != len(startup) {
		t.Fatalf("Write: n=%d err=%v", n, err)
	}
	if _, err := rw.Write(startup); !errors.Is(err, tpmsim.ErrResponsePending) {
		t.Fatalf("second Write: %v, want ErrResponsePending", err)
	}
	if _, err := rw.Read(got); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if rc := binary.BigEndian.Uint32(got[6:10]); rc != uint32(tpm2.TPMRCInitialize) {
		t.Fatalf("Startup rc = %#x, want TPM_RC_INITIALIZE", rc)
	}
	if _, err := rw.Read(got); !errors.Is(err, tpmsim.ErrNoResponse) {
		t.Fatalf("empty Read: %v, want ErrNoResponse", err)
	}
	// Short, oversize and bad tag.
	for _, tc := range []struct {
		name string
		cmd  []byte
		want tpm2.TPMRC
	}{
		{"short", []byte{0x80, 0x01, 0}, tpm2.TPMRCCommandSize},
		{"oversize", []byte{0x80, 0x01, 0x00, 0x13, 0x88, 0, 0, 1, 0x7a}, tpm2.TPMRCCommandSize},
		{"bad-tag", []byte{0x80, 0x03, 0, 0, 0, 0x0a, 0, 0, 1, 0x7a}, tpm2.TPMRC(0x1e)},
	} {
		if _, err := rw.Write(tc.cmd); err != nil {
			t.Fatalf("%s: Write: %v", tc.name, err)
		}
		n, err := rw.Read(got)
		if err != nil {
			t.Fatalf("%s: Read: %v", tc.name, err)
		}
		if n != 10 {
			t.Fatalf("%s: response is %d bytes, want 10", tc.name, n)
		}
		if rc := binary.BigEndian.Uint32(got[6:10]); rc != uint32(tc.want) {
			t.Fatalf("%s: rc = %#x, want %#x", tc.name, rc, uint32(tc.want))
		}
	}
	// Read after Close.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := rw.Write(startup); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Write after Close: %v, want ErrClosed", err)
	}
	if _, err := rw.Read(got); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Read after Close: %v, want ErrClosed", err)
	}
	if _, err := s.Transport().Send(startup); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Send after Close: %v, want ErrClosed", err)
	}
}

// TestUnknownCommand checks the response to an unlisted command code.
func TestUnknownCommand(t *testing.T) {
	s := newTPM(t)
	cmd := []byte{0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x01, 0x99}
	out, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if rc := binary.BigEndian.Uint32(out[6:10]); rc != 0x143 {
		t.Fatalf("rc = %#x, want TPM_RC_COMMAND_CODE 0x143", rc)
	}
}

// TestEKStableAndCertified checks the EK is a stable primary and its
// certificate matches.
func TestEKStableAndCertified(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("ek-seed")))
	check := func(stage string) {
		t.Helper()
		for _, tc := range []struct {
			alg  tpmsim.EKAlg
			tmpl tpm2.TPMTPublic
		}{
			{tpmsim.EKRSA2048, tpm2.RSAEKTemplate},
			{tpmsim.EKECCP256, tpm2.ECCEKTemplate},
		} {
			area := ekPubArea(t, s.Transport(), tc.tmpl)
			key, err := tpm2.Pub(*area)
			if err != nil {
				t.Fatalf("%s: Pub: %v", stage, err)
			}
			want := s.EKPublic(tc.alg)
			if !publicEqual(key, want) {
				t.Fatalf("%s: %s CreatePrimary key differs from EKPublic", stage, tc.alg)
			}
			certDER := s.EKCertificate(tc.alg)
			cert, err := x509.ParseCertificate(certDER)
			if err != nil {
				t.Fatalf("%s: parsing EK certificate: %v", stage, err)
			}
			if !publicEqual(cert.PublicKey, want) {
				t.Fatalf("%s: %s certificate key differs from EKPublic", stage, tc.alg)
			}
		}
	}
	check("fresh")
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	check("after Reset")
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	check("after Restart")
	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re, err := tpmsim.Open(tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re.Close()
	for _, tc := range []struct {
		alg  tpmsim.EKAlg
		tmpl tpm2.TPMTPublic
	}{
		{tpmsim.EKRSA2048, tpm2.RSAEKTemplate},
		{tpmsim.EKECCP256, tpm2.ECCEKTemplate},
	} {
		area := ekPubArea(t, re.Transport(), tc.tmpl)
		key, _ := tpm2.Pub(*area)
		if !publicEqual(key, s.EKPublic(tc.alg)) {
			t.Fatalf("reopened %s EK differs", tc.alg)
		}
	}
}

// publicEqual compares two public keys by their PKIX encoding, which avoids
// the deprecated raw coordinate fields and works for every key type.
func publicEqual(a, b crypto.PublicKey) bool {
	ap, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bp, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ap, bp)
}

// TestEKCertificateProfile checks the EK certificate profile.
func TestEKCertificateProfile(t *testing.T) {
	clock := func() time.Time { return time.Date(2030, 5, 4, 3, 2, 1, 0, time.UTC) }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("profile")))
	ca := s.EKCA()
	for _, alg := range []tpmsim.EKAlg{tpmsim.EKRSA2048, tpmsim.EKECCP256} {
		cert, err := x509.ParseCertificate(s.EKCertificate(alg))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if len(cert.Subject.Names) != 0 && cert.Subject.String() != "" {
			t.Errorf("%s: subject is not empty: %q", alg, cert.Subject)
		}
		// Go's x509 parser records a critical subjectAltName that holds only a
		// directoryName as unhandled, because it extracts only DNS, email, IP
		// and URI names. Clear that field so the chain check can run; the SAN
		// contents are checked separately below.
		leaf := *cert
		leaf.UnhandledCriticalExtensions = nil
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:       rootsOf(ca),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			CurrentTime: clock(),
		}); err != nil {
			t.Errorf("%s: chain: %v", alg, err)
		}
		if cert.IsCA {
			t.Errorf("%s: IsCA is true", alg)
		}
		if len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 1 {
			t.Errorf("%s: EKU = %v / %v, want only tcg-kp-EKCertificate", alg, cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
		}
		if len(cert.UnknownExtKeyUsage) == 1 && !cert.UnknownExtKeyUsage[0].Equal(asn1.ObjectIdentifier{2, 23, 133, 8, 1}) {
			t.Errorf("%s: EKU OID = %v", alg, cert.UnknownExtKeyUsage[0])
		}
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 && cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
			t.Errorf("%s: both keyEncipherment and keyAgreement set", alg)
		}
		switch alg {
		case tpmsim.EKRSA2048:
			if cert.KeyUsage != x509.KeyUsageKeyEncipherment {
				t.Errorf("RSA keyUsage = %v, want keyEncipherment", cert.KeyUsage)
			}
		case tpmsim.EKECCP256:
			if cert.KeyUsage != x509.KeyUsageKeyAgreement {
				t.Errorf("ECC keyUsage = %v, want keyAgreement", cert.KeyUsage)
			}
		}
		if cert.NotBefore.After(clock()) {
			t.Errorf("%s: notBefore %v is after the clock", alg, cert.NotBefore)
		}
		if got := cert.NotAfter.UTC().Format(time.RFC3339); got != "9999-12-31T23:59:59Z" {
			t.Errorf("%s: notAfter = %s", alg, got)
		}
		if cert.SerialNumber.Bit(127) != 0 {
			t.Errorf("%s: serial has its top bit set", alg)
		}
		// The SAN is critical and carries the three TCG attributes.
		var sanExt *x509.Certificate
		_ = sanExt
		found := false
		for _, e := range cert.Extensions {
			if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
				continue
			}
			found = true
			if !e.Critical {
				t.Errorf("%s: SAN is not critical", alg)
			}
			mfr, model, version := parseSAN(t, e.Value)
			if !strings.HasPrefix(mfr, "id:") || len(mfr) != 11 {
				t.Errorf("%s: tpmManufacturer = %q", alg, mfr)
			}
			if model == "" {
				t.Errorf("%s: tpmModel is empty", alg)
			}
			if !strings.HasPrefix(version, "id:") || len(version) != 11 {
				t.Errorf("%s: tpmVersion = %q", alg, version)
			}
			if mfr != "id:53494D55" {
				t.Errorf("%s: default tpmManufacturer = %q, want id:53494D55", alg, mfr)
			}
		}
		if !found {
			t.Errorf("%s: no subjectAltName", alg)
		}
		if cert.AuthorityKeyId == nil {
			t.Errorf("%s: no authorityKeyIdentifier", alg)
		}
		// NV attributes and data.
		nv, err := tpm2.NVReadPublic{NVIndex: algNV(alg)}.Execute(s.Transport())
		if err != nil {
			t.Fatalf("%s: NVReadPublic: %v", alg, err)
		}
		pub, err := nv.NVPublic.Contents()
		if err != nil {
			t.Fatalf("%s: NVPublic: %v", alg, err)
		}
		a := pub.Attributes
		if !a.PPWrite || !a.WriteDefine || !a.PPRead || !a.OwnerRead || !a.AuthRead || !a.NoDA || !a.Written || !a.PlatformCreate {
			t.Errorf("%s: NV attributes = %+v", alg, a)
		}
		if pub.NameAlg != tpm2.TPMAlgSHA256 || len(pub.AuthPolicy.Buffer) != 0 {
			t.Errorf("%s: NV nameAlg/policy = %v/%x", alg, pub.NameAlg, pub.AuthPolicy.Buffer)
		}
		if int(pub.DataSize) != len(s.EKCertificate(alg)) {
			t.Errorf("%s: NV dataSize = %d, want %d", alg, pub.DataSize, len(s.EKCertificate(alg)))
		}
	}
}

func algNV(alg tpmsim.EKAlg) tpm2.TPMHandle {
	if alg == tpmsim.EKECCP256 {
		return 0x01C0000A
	}
	return 0x01C00002
}

func rootsOf(ca *tpmsim.CA) *x509.CertPool {
	pool := x509.NewCertPool()
	root := ca.Cert
	if len(ca.Chain) > 0 {
		root = ca.Chain[len(ca.Chain)-1]
	}
	pool.AddCert(root)
	return pool
}

// parseSAN decodes a directoryName subjectAltName.
func parseSAN(t *testing.T, der []byte) (manufacturer, model, version string) {
	t.Helper()
	var names []asn1.RawValue
	if _, err := asn1.Unmarshal(der, &names); err != nil {
		t.Fatalf("parsing GeneralNames: %v", err)
	}
	if len(names) == 0 || names[0].Class != 2 || names[0].Tag != 4 {
		t.Fatalf("SAN is not a directoryName: %+v", names)
	}
	var rdns []asn1.RawValue
	if _, err := asn1.Unmarshal(names[0].Bytes, &rdns); err != nil {
		t.Fatalf("parsing RDNSequence: %v", err)
	}
	for _, rdn := range rdns {
		var atv []asn1.RawValue
		if _, err := asn1.Unmarshal(rdn.Bytes, &atv); err != nil || len(atv) != 2 {
			t.Fatalf("parsing AttributeTypeAndValue: %v", err)
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(atv[0].FullBytes, &oid); err != nil {
			t.Fatalf("parsing OID: %v", err)
		}
		val := string(atv[1].Bytes)
		switch {
		case oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 2, 1}):
			manufacturer = val
		case oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 2, 2}):
			model = val
		case oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 2, 3}):
			version = val
		}
	}
	return
}

// TestNVChunkedRead checks NV size limits and chunked reads.
func TestNVChunkedRead(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	idx := tpm2.TPMHandle(0x01500030)
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   2048,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace(2048): %v", err)
	}
	tooBig := pub
	tooBig.NVIndex = tpm2.TPMIRHNVIndex(0x01500031)
	tooBig.DataSize = 2049
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tooBig)}).Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("NV_DefineSpace(2049) = %v, want TPM_RC_SIZE", err)
	}
	nrp, err := tpm2.NVReadPublic{NVIndex: idx}.Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	first := make([]byte, 1024)
	for i := range first {
		first[i] = byte(i)
	}
	second := make([]byte, 1024)
	for i := range second {
		second[i] = byte(255 - i)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: first}}).Execute(tr); err != nil {
		t.Fatalf("NV_Write(0): %v", err)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: second}, Offset: 1024}).Execute(tr); err != nil {
		t.Fatalf("NV_Write(1024): %v", err)
	}
	r1, err := tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1024}.Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read(0): %v", err)
	}
	r2, err := tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1024, Offset: 1024}.Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read(1024): %v", err)
	}
	if !bytes.Equal(r1.Data.Buffer, first) || !bytes.Equal(r2.Data.Buffer, second) {
		t.Fatal("chunked NV read returned the wrong bytes")
	}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1025}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("NV_Read(1025) = %v, want TPM_RC_VALUE", err)
	}
}

// ---------- lifecycle helpers ----------

// clockState issues a Quote with a throwaway AK and returns the TPMS_ATTEST
// clock info. It never calls State, so it observes the clock as a command does.
func clockState(t *testing.T, s *tpmsim.TPM) tpm2.TPMSClockInfo {
	t.Helper()
	tr := s.Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	q, err := (tpm2.Quote{
		SignHandle: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: ak.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	attest := tpm2.Marshal(q.Quoted)[2:]
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		t.Fatalf("unmarshalling TPMS_ATTEST: %v", err)
	}
	return at.ClockInfo
}

// TestClockAndCounters checks the clock, the reset and restart counters and the
// safe flag across every start transition.
func TestClockAndCounters(t *testing.T) {
	now := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := func() time.Time { return now }
	fresh := func() *tpmsim.TPM {
		return newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("clock")))
	}

	s := fresh()
	if cs := clockState(t, s); cs.Clock != 0 || cs.ResetCount != 0 || cs.RestartCount != 0 || !cs.Safe {
		t.Fatalf("after manufacture: %+v, want clock 0, reset 0, restart 0, safe", cs)
	}
	// Time advances while the TPM is open, without any State call.
	now = now.Add(1500 * time.Millisecond)
	if cs := clockState(t, s); cs.Clock != 1500 {
		t.Fatalf("after +1500ms: clock %d, want 1500", cs.Clock)
	}
	// A clock that runs backwards never lowers the counter.
	now = now.Add(-5 * time.Second)
	if cs := clockState(t, s); cs.Clock != 1500 {
		t.Fatalf("after a backwards clock: %d, want 1500", cs.Clock)
	}
	now = now.Add(5 * time.Second)

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if cs := clockState(t, s); cs.ResetCount != 1 || cs.RestartCount != 0 || !cs.Safe {
		t.Fatalf("after Reset: %+v, want reset 1, restart 0, safe", cs)
	}
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if cs := clockState(t, s); cs.ResetCount != 1 || cs.RestartCount != 1 || !cs.Safe {
		t.Fatalf("after Restart: %+v, want reset 1, restart 1, safe", cs)
	}

	// A live snapshot taken after a start is an unorderly resume.
	live := fresh()
	if err := live.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	img, err := live.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	live.Close()
	re, err := tpmsim.Open(tpmsim.WithClock(clock), tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen live: %v", err)
	}
	if cs := clockState(t, re); cs.ResetCount != 1 || cs.RestartCount != 0 || cs.Safe {
		t.Fatalf("unorderly resume: %+v, want reset 1, restart 0, unsafe", cs)
	}
	re.Close()

	// A closed image is an orderly reset, and the time spent closed is excluded.
	closed := fresh()
	now = now.Add(1500 * time.Millisecond)
	if err := closed.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	frozen, err := closed.State()
	if err != nil {
		t.Fatalf("State after Close: %v", err)
	}
	now = now.Add(5 * time.Second)
	again, err := closed.State()
	if err != nil {
		t.Fatalf("State after Close (2): %v", err)
	}
	if !bytes.Equal(frozen, again) {
		t.Fatal("the closed image changed after time passed")
	}
	re2, err := tpmsim.Open(tpmsim.WithClock(clock), tpmsim.WithState(frozen))
	if err != nil {
		t.Fatalf("reopen closed: %v", err)
	}
	defer re2.Close()
	if cs := clockState(t, re2); cs.ResetCount != 1 || cs.RestartCount != 0 || !cs.Safe {
		t.Fatalf("closed reopen: %+v, want reset 1, restart 0, safe", cs)
	}
	if cs := clockState(t, re2); cs.Clock != 1500 {
		t.Fatalf("closed reopen clock: %d, want 1500 (time closed must be excluded)", cs.Clock)
	}
}

// TestPersistenceStateAndFile checks that NV, the seeds and the clock survive
// Close and reopen from both State and StatePath, that a corrupt image returns
// ErrState, and that the file appears only at Close with mode 0600.
func TestPersistenceStateAndFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tpm.state")
	now := time.Date(2032, 2, 3, 4, 5, 6, 0, time.UTC)
	s := newTPM(t, tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithStatePath(path), tpmsim.WithSeed([]byte("path")))
	tr := s.Transport()
	idx := tpm2.TPMHandle(0x01500040)
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   8,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("persist!")}}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	ek := s.EKPublic(tpmsim.EKRSA2048)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("state file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state file mode %o, want 0600", perm)
	}
	re, err := tpmsim.Open(tpmsim.WithStatePath(path), tpmsim.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re.Close()
	if !publicEqual(re.EKPublic(tpmsim.EKRSA2048), ek) {
		t.Fatal("the EK changed across a StatePath round trip")
	}
	got, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 8}).Execute(re.Transport())
	if err != nil {
		t.Fatalf("NV_Read after reopen: %v", err)
	}
	if !bytes.Equal(got.Data.Buffer, []byte("persist!")) {
		t.Fatalf("NV data after reopen = %q", got.Data.Buffer)
	}
	// A corrupt image is refused.
	if _, err := tpmsim.Open(tpmsim.WithState([]byte("TPMSIMv1 not really"))); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("corrupt image: %v, want ErrState", err)
	}
	bad := append([]byte(nil), frozenBytes(t, path)...)
	bad[len(bad)-1] ^= 0xff
	if _, err := tpmsim.Open(tpmsim.WithState(bad)); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("tampered image: %v, want ErrState", err)
	}
	// The same state round-trips through an in-memory image, and the clock is
	// carried across it.
	now = now.Add(2500 * time.Millisecond)
	img, err := re.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re.Close()
	fromImage, err := tpmsim.Open(tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen from State: %v", err)
	}
	defer fromImage.Close()
	if !publicEqual(fromImage.EKPublic(tpmsim.EKRSA2048), ek) {
		t.Fatal("the EK changed across a State round trip")
	}
	got2, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 8}).Execute(fromImage.Transport())
	if err != nil {
		t.Fatalf("NV_Read after a State round trip: %v", err)
	}
	if !bytes.Equal(got2.Data.Buffer, []byte("persist!")) {
		t.Fatalf("NV data after a State round trip = %q", got2.Data.Buffer)
	}
	if cs := clockState(t, fromImage); cs.Clock != 2500 {
		t.Fatalf("clock after a State round trip = %d, want 2500", cs.Clock)
	}
}

func frozenBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return b
}

// ---------- deterministic randomness ----------

// fixedRand is a reproducible io.Reader, so two TPMs built the same way draw
// the same serial numbers and nonces.
type fixedRand struct {
	s [32]byte
	n uint64
}

func newFixedRand() *fixedRand { return &fixedRand{} }

func (r *fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		r.s[0] = byte(r.n)
		r.s[1] = byte(r.n >> 8)
		r.s[2] = byte(r.n >> 16)
		sum := sha256.Sum256(r.s[:])
		p[i] = sum[0]
	}
	return len(p), nil
}

// ---------- remaining acceptance tests ----------

// TestRestrictedKeyRefusesSign checks the hashcheck ticket contract.
func TestRestrictedKeyRefusesSign(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("sign")))
	tr := s.Transport()
	key := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	named := tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}

	// A ticket with a valid tag but no digest is refused.
	if _, err := (tpm2.Sign{
		KeyHandle:  named,
		Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCTicket) {
		t.Fatalf("Sign with a null ticket: %v, want TPM_RC_TICKET", err)
	}
	// A tag other than TPM_ST_HASHCHECK is a tag error, as on the reference.
	if _, err := (tpm2.Sign{
		KeyHandle:  named,
		Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTNull, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCTag) {
		t.Fatalf("Sign with a null-tagged ticket: %v, want TPM_RC_TAG", err)
	}
	h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if len(h.Validation.Digest.Buffer) == 0 {
		t.Fatal("Hash returned a null ticket for ordinary data")
	}
	// The ticket Hash returns certifies the digest it returns.
	if _, err := (tpm2.Sign{KeyHandle: named, Digest: tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer}, Validation: h.Validation}).Execute(tr); err != nil {
		t.Fatalf("Sign with the Hash ticket and digest: %v", err)
	}
	// It does not certify the message the digest came from.
	if _, err := (tpm2.Sign{KeyHandle: named, Digest: tpm2.TPM2BDigest{Buffer: []byte("abc")}, Validation: h.Validation}).Execute(tr); !errors.Is(err, tpm2.TPMRCTicket) {
		t.Fatalf("Sign with the message: %v, want TPM_RC_TICKET", err)
	}
	// Data that claims to be TPM-generated gets a null ticket.
	g, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: append([]byte{0xff, 0x54, 0x43, 0x47}, "abc"...)}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash of generated-prefixed data: %v", err)
	}
	if len(g.Validation.Digest.Buffer) != 0 || g.Validation.Hierarchy != tpm2.TPMRHNull {
		t.Fatalf("generated-prefix ticket %+v, want a null ticket", g.Validation)
	}
	// A template with a restricted signing key and no scheme is refused.
	bad := akTemplate(tpm2.TPMAlgECC)
	bad.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256})
	if _, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(bad)}).Execute(tr); !errors.Is(err, tpm2.TPMRCScheme) {
		t.Fatalf("CreatePrimary with a scheme-less restricted signing key: %v, want TPM_RC_SCHEME", err)
	}
}

// TestCertifyAndQuoteVerify checks that Quote and Certify signatures verify
// with the crypto package and that their fields are correct.
func TestCertifyAndQuoteVerify(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("attest")))
	tr := s.Transport()
	qualifying := []byte("a qualifying nonce")

	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgECC, tpm2.TPMAlgRSA} {
		key := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(alg))
		named := tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}
		qr, err := (tpm2.Quote{
			SignHandle:     named,
			QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
			InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
				{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
			}},
		}).Execute(tr)
		if err != nil {
			t.Fatalf("%v: Quote: %v", alg, err)
		}
		attest := tpm2.Marshal(qr.Quoted)[2:]
		at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
		if err != nil {
			t.Fatalf("%v: TPMS_ATTEST: %v", alg, err)
		}
		if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestQuote {
			t.Fatalf("%v: magic/type %x/%x", alg, at.Magic, at.Type)
		}
		if !bytes.Equal(at.ExtraData.Buffer, qualifying) {
			t.Fatalf("%v: extraData %q", alg, at.ExtraData.Buffer)
		}
		qi, err := at.Attested.Quote()
		if err != nil {
			t.Fatalf("%v: quote info: %v", alg, err)
		}
		// The PCR digest must cover the quoted selection.
		b := tpm2.TPMLPCRSelection{PCRSelections: qi.PCRSelect.PCRSelections}
		if len(b.PCRSelections) != 1 || b.PCRSelections[0].Hash != tpm2.TPMAlgSHA256 {
			t.Fatalf("%v: PCR selection %+v", alg, b)
		}
		sum := sha256.Sum256(attest)
		if err := verifySignature(s.EKCA(), nil, key, alg, sum[:], qr.Signature); err != nil {
			t.Fatalf("%v: Quote signature: %v", alg, err)
		}

		// Certify this key with itself.
		cr, err := (tpm2.Certify{
			ObjectHandle:   named,
			SignHandle:     named,
			QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
			InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		}).Execute(tr)
		if err != nil {
			t.Fatalf("%v: Certify: %v", alg, err)
		}
		cAttest := tpm2.Marshal(cr.CertifyInfo)[2:]
		ca, err := tpm2.Unmarshal[tpm2.TPMSAttest](cAttest)
		if err != nil {
			t.Fatalf("%v: certify TPMS_ATTEST: %v", alg, err)
		}
		if ca.Magic != tpm2.TPMGeneratedValue || ca.Type != tpm2.TPMSTAttestCertify {
			t.Fatalf("%v: certify magic/type %x/%x", alg, ca.Magic, ca.Type)
		}
		if !bytes.Equal(ca.ExtraData.Buffer, qualifying) {
			t.Fatalf("%v: certify extraData %q", alg, ca.ExtraData.Buffer)
		}
		ci, err := ca.Attested.Certify()
		if err != nil {
			t.Fatalf("%v: certify info: %v", alg, err)
		}
		if !bytes.Equal(ci.Name.Buffer, key.Name.Buffer) {
			t.Fatalf("%v: certified name %x, want %x", alg, ci.Name.Buffer, key.Name.Buffer)
		}
		cSum := sha256.Sum256(cAttest)
		if err := verifySignature(s.EKCA(), nil, key, alg, cSum[:], cr.Signature); err != nil {
			t.Fatalf("%v: Certify signature: %v", alg, err)
		}
	}
}

// verifySignature checks a TPMT_SIGNATURE over digest with a key's public part.
func verifySignature(_ *tpmsim.CA, _ any, key *tpm2.CreatePrimaryResponse, alg tpm2.TPMAlgID, digest []byte, sig tpm2.TPMTSignature) error {
	pub, err := tpm2.Pub(*mustContents(key))
	if err != nil {
		return err
	}
	switch alg {
	case tpm2.TPMAlgECC:
		es, err := sig.Signature.ECDSA()
		if err != nil {
			return err
		}
		r := new(big.Int).SetBytes(es.SignatureR.Buffer)
		ss := new(big.Int).SetBytes(es.SignatureS.Buffer)
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), digest, r, ss) {
			return errors.New("ECDSA signature does not verify")
		}
	case tpm2.TPMAlgRSA:
		rs, err := sig.Signature.RSASSA()
		if err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, digest, rs.Sig.Buffer)
	}
	return nil
}

func mustContents(r *tpm2.CreatePrimaryResponse) *tpm2.TPMTPublic {
	p, err := r.OutPublic.Contents()
	if err != nil {
		panic(err)
	}
	return p
}

// TestPolicySecretActivateCredential checks the whole credential-activation
// path for both EKs and both generators.
func TestPolicySecretActivateCredential(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("activate")))
	tr := s.Transport()
	secret := []byte("a 32-byte credential value here")

	for _, ekAlg := range []tpmsim.EKAlg{tpmsim.EKRSA2048, tpmsim.EKECCP256} {
		tmpl := tpm2.RSAEKTemplate
		if ekAlg == tpmsim.EKECCP256 {
			tmpl = tpm2.ECCEKTemplate
		}
		ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tmpl)
		ekPub, err := ek.OutPublic.Contents()
		if err != nil {
			t.Fatalf("%s: EK public: %v", ekAlg, err)
		}
		ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
		akName := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}

		// Our MakeCredential.
		idObject, encSecret, err := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
		if err != nil {
			t.Fatalf("%s: MakeCredential: %v", ekAlg, err)
		}
		if got := activate(t, tr, akName, ek, idObject, encSecret); !bytes.Equal(got, secret) {
			t.Fatalf("%s: activated %q, want %q", ekAlg, got, secret)
		}
		// A secret longer than the name-algorithm digest is refused.
		if _, _, err := tpmsim.MakeCredential(ekPub, ak.Name, make([]byte, 33), nil); !errors.Is(err, tpmsim.ErrCredential) {
			t.Fatalf("%s: 33-byte secret: %v, want ErrCredential", ekAlg, err)
		}
		// A template that is not a low-range EK is refused.
		if _, _, err := tpmsim.MakeCredential(&tpm2.RSAEKTemplate, ak.Name, secret, nil); err == nil {
			t.Fatalf("%s: RSAEKTemplate has an empty unique and must still be accepted", ekAlg)
		}

		// The legacy generator, which returns the buffers with their 2-byte
		// size prefixes.
		pub, err := tpm2.Pub(*ekPub)
		if err != nil {
			t.Fatalf("%s: EK key: %v", ekAlg, err)
		}
		hv := &legacy.HashValue{Alg: legacy.AlgSHA256, Value: ak.Name.Buffer[2:]}
		legacyID, legacySecret, err := credactivation.Generate(hv, pub, 16, secret)
		if err != nil {
			t.Fatalf("%s: credactivation.Generate: %v", ekAlg, err)
		}
		if got := activate(t, tr, akName, ek, legacyID[2:], legacySecret[2:]); !bytes.Equal(got, secret) {
			t.Fatalf("%s: legacy-activated %q, want %q", ekAlg, got, secret)
		}
		// A corrupted blob must be refused.
		bad := append([]byte(nil), idObject...)
		bad[len(bad)-1] ^= 0x01
		if _, err := activateErr(tr, akName, ek, bad, encSecret); err == nil {
			t.Fatalf("%s: a corrupted credential blob was accepted", ekAlg)
		}
		for _, h := range []tpm2.TPMHandle{ak.ObjectHandle, ek.ObjectHandle} {
			if _, err := (tpm2.FlushContext{FlushHandle: h}).Execute(tr); err != nil {
				t.Fatalf("%s: FlushContext: %v", ekAlg, err)
			}
		}
	}
}

// activate runs one policy-session activation and returns the recovered secret.
func activate(t *testing.T, tr transport.TPM, ak tpm2.NamedHandle, ek *tpm2.CreatePrimaryResponse, idObject, encSecret []byte) []byte {
	t.Helper()
	out, err := activateErr(tr, ak, ek, idObject, encSecret)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	return out
}

func activateErr(tr transport.TPM, ak tpm2.NamedHandle, ek *tpm2.CreatePrimaryResponse, idObject, encSecret []byte) ([]byte, error) {
	sess := tpm2.Policy(tpm2.TPMAlgSHA256, 32, func(t transport.TPM, handle tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
		_, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, NonceTPM: nonce}).Execute(t)
		return err
	})
	r, err := (tpm2.ActivateCredential{
		ActivateHandle: ak,
		KeyHandle:      tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: sess},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idObject},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encSecret},
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return r.CertInfo.Buffer, nil
}

// TestDictionaryAttack checks the dictionary-attack lockout and its reset.
func TestDictionaryAttack(t *testing.T) {
	now := time.Date(2035, 5, 5, 5, 5, 5, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("da")))
	tr := s.Transport()

	da := createPrimary(t, tr, tpm2.TPMRHOwner, signTemplate(tpm2.TPMAlgECC))
	daNamed := tpm2.NamedHandle{Handle: da.ObjectHandle, Name: da.Name}
	noDA := createPrimary(t, tr, tpm2.TPMRHOwner, noDATemplate(tpm2.TPMAlgECC))
	noDANamed := tpm2.NamedHandle{Handle: noDA.ObjectHandle, Name: noDA.Name}

	badAuth := tpm2.PasswordAuth([]byte("wrong"))
	sign := func(key tpm2.NamedHandle, sess tpm2.Session) error {
		_, err := (tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: sess},
			Digest:    tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
			// An empty ticket with a valid tag: an unrestricted key accepts it
			// and only checks the digest size.
			Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
		}).Execute(tr)
		return err
	}
	for i := 0; i < 3; i++ {
		if err := sign(daNamed, badAuth); !errors.Is(err, tpm2.TPMRCAuthFail) {
			t.Fatalf("failure %d: %v, want TPM_RC_AUTH_FAIL", i+1, err)
		}
	}
	if err := sign(daNamed, badAuth); !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("after three failures: %v, want TPM_RC_LOCKOUT", err)
	}
	// A correct password is refused while locked out.
	if err := sign(daNamed, tpm2.PasswordAuth(nil)); !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("correct password during lockout: %v, want TPM_RC_LOCKOUT", err)
	}
	// A NO_DA key is never locked out, and its failures are BAD_AUTH.
	for i := 0; i < 5; i++ {
		if err := sign(noDANamed, badAuth); !errors.Is(err, tpm2.TPMRCBadAuth) {
			t.Fatalf("NO_DA failure %d: %v, want TPM_RC_BAD_AUTH", i+1, err)
		}
	}
	// go-tpm v0.9.8 has no struct for TPM2_DictionaryAttackLockReset, so the
	// command is built by hand: lockHandle TPM_RH_LOCKOUT with an empty
	// password session.
	dalr := []byte{
		0x80, 0x02, 0, 0, 0, 0x1b, 0, 0, 1, 0x39,
		0x40, 0, 0, 0x0a,
		0, 0, 0, 0x09, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0,
	}
	out, err := tr.Send(dalr)
	if err != nil || binary.BigEndian.Uint32(out[6:10]) != 0 {
		t.Fatalf("DictionaryAttackLockReset: %v %x", err, out)
	}
	if err := sign(daNamed, tpm2.PasswordAuth(nil)); err != nil {
		t.Fatalf("after the lockout reset: %v", err)
	}

	// Lockout also expires on its own: three more failures lock the key, and
	// advancing the clock past TPM_PT_LOCKOUT_RECOVERY clears it without any
	// command of its own.
	for i := 0; i < 3; i++ {
		if err := sign(daNamed, badAuth); !errors.Is(err, tpm2.TPMRCAuthFail) {
			t.Fatalf("re-lock failure %d: %v", i+1, err)
		}
	}
	if err := sign(daNamed, badAuth); !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("after three more failures: %v, want TPM_RC_LOCKOUT", err)
	}
	now = now.Add(1001 * time.Second)
	if err := sign(daNamed, tpm2.PasswordAuth(nil)); err != nil {
		t.Fatalf("after the lockout recovery interval: %v", err)
	}
}

// noDATemplate is a signing key exempt from dictionary-attack protection.
func noDATemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	p := signTemplate(alg)
	p.ObjectAttributes.NoDA = true
	return p
}

// TestInsideSynctest runs a full EK read, activation and quote inside a
// testing/synctest bubble, which proves the TPM starts no background goroutines.
func TestInsideSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := tpmsimtest.New(t, tpmsim.WithSeed([]byte("synctest")))
		tr := s.Transport()
		ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
		ekPub, err := ek.OutPublic.Contents()
		if err != nil {
			t.Fatalf("EK public: %v", err)
		}
		ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
		akName := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
		secret := []byte("inside a bubble")
		idObject, encSecret, err := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
		if err != nil {
			t.Fatalf("MakeCredential: %v", err)
		}
		if got := activate(t, tr, akName, ek, idObject, encSecret); !bytes.Equal(got, secret) {
			t.Fatalf("activated %q", got)
		}
		if _, err := (tpm2.Quote{
			SignHandle: akName,
			InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
				{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0xff, 0xff, 0xff}},
			}},
		}).Execute(tr); err != nil {
			t.Fatalf("Quote: %v", err)
		}
		// The certificate indices read back inside the bubble too.
		nrp, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(0x01C00002)}).Execute(tr)
		if err != nil {
			t.Fatalf("NV_ReadPublic: %v", err)
		}
		np, err := nrp.NVPublic.Contents()
		if err != nil {
			t.Fatalf("NVPublic: %v", err)
		}
		cert, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: 0x01C00002, Name: nrp.NVName}, Size: np.DataSize}).Execute(tr)
		if err != nil {
			t.Fatalf("NV_Read of the EK certificate: %v", err)
		}
		if _, err := x509.ParseCertificate(cert.Data.Buffer); err != nil {
			t.Fatalf("the EK certificate chunk does not parse: %v", err)
		}
	})
}

// TestConcurrentUse hammers one TPM from many goroutines while the test reads
// events, takes snapshots and injects faults.
func TestConcurrentUse(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("concurrent")), tpmsim.WithMaxObjects(8))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := s.Transport()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A concurrently injected retry fault may answer any command;
				// that is the behaviour under test, not a failure.
				ok := func(err error) bool { return err == nil || errors.Is(err, tpm2.TPMRCRetry) }
				if _, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("x")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr); !ok(err) {
					t.Errorf("Hash: %v", err)
					return
				}
				if _, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, Property: 0, PropertyCount: 1}).Execute(tr); !ok(err) {
					t.Errorf("GetCapability: %v", err)
					return
				}
				k, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.RSASRKTemplate)}).Execute(tr)
				if errors.Is(err, tpm2.TPMRCRetry) {
					continue
				}
				if err != nil {
					t.Errorf("CreatePrimary: %v", err)
					return
				}
				if _, err := (tpm2.FlushContext{FlushHandle: k.ObjectHandle}).Execute(tr); !ok(err) {
					t.Errorf("FlushContext: %v", err)
					return
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		_ = s.Events()
		if _, err := s.State(); err != nil {
			t.Fatalf("State: %v", err)
		}
		remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1})
		remove()
	}
	close(stop)
	wg.Wait()
}

// TestTwoTPMsIndependent checks that two instances share no state.
func TestTwoTPMsIndependent(t *testing.T) {
	a := newTPM(t, tpmsim.WithSeed([]byte("aaaa")))
	b := newTPM(t, tpmsim.WithSeed([]byte("bbbb")))
	if publicEqual(a.EKPublic(tpmsim.EKRSA2048), b.EKPublic(tpmsim.EKRSA2048)) {
		t.Fatal("two TPMs with different seeds produced the same EK")
	}
	// A transient object on one is not visible on the other.
	ka := createPrimary(t, a.Transport(), tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
	if _, err := (tpm2.ReadPublic{ObjectHandle: ka.ObjectHandle}).Execute(b.Transport()); err == nil {
		t.Fatal("an object loaded on one TPM is visible on another")
	}
	// An NV index defined on one is not defined on the other.
	idx := tpm2.TPMHandle(0x01500050)
	pub := tpm2.TPMSNVPublic{NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256, DataSize: 4}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(a.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(b.Transport()); err == nil {
		t.Fatal("an NV index defined on one TPM is visible on another")
	}
	// Faults injected on one do not fire on the other.
	remove := a.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry})
	defer remove()
	if _, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("x")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(b.Transport()); err != nil {
		t.Fatalf("the other TPM saw a fault: %v", err)
	}
	if len(b.Events()) != 0 {
		t.Fatal("the other TPM logged an event")
	}
}

// TestDeterministicManufacture checks that a fixed Seed, Rand and Clock give a
// reproducible EK and certificate.
func TestDeterministicManufacture(t *testing.T) {
	seed := []byte("deterministic-seed")
	now := time.Date(2036, 6, 6, 6, 6, 6, 0, time.UTC)
	clock := func() time.Time { return now }
	build := func() *tpmsim.TPM {
		return tpmsimtest.New(t, tpmsim.WithSeed(seed), tpmsim.WithRand(newFixedRand()), tpmsim.WithClock(clock))
	}
	a, b := build(), build()
	for _, alg := range []tpmsim.EKAlg{tpmsim.EKRSA2048, tpmsim.EKECCP256} {
		if !publicEqual(a.EKPublic(alg), b.EKPublic(alg)) {
			t.Fatalf("%s: EKs differ", alg)
		}
		ca, err := x509.ParseCertificate(a.EKCertificate(alg))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		cb, err := x509.ParseCertificate(b.EKCertificate(alg))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if !bytes.Equal(ca.RawTBSCertificate, cb.RawTBSCertificate) {
			t.Fatalf("%s: certificate bodies differ", alg)
		}
		if ca.SignatureAlgorithm != cb.SignatureAlgorithm {
			t.Fatalf("%s: signature algorithms differ", alg)
		}
	}
	c := tpmsimtest.New(t, tpmsim.WithSeed([]byte("another-seed")), tpmsim.WithRand(newFixedRand()), tpmsim.WithClock(clock))
	if publicEqual(a.EKPublic(tpmsim.EKRSA2048), c.EKPublic(tpmsim.EKRSA2048)) {
		t.Fatal("a different Seed produced the same EK")
	}
}

// TestSeedDerivation checks the EK CA root key against the documented derivation.
func TestSeedDerivation(t *testing.T) {
	seed := []byte("ekca-derivation")
	s := newTPM(t, tpmsim.WithSeed(seed))
	want, err := tpmsim.DeriveKey(seed, "tpmsim/ekca/root", "P-256")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	got, ok := s.EKCA().Key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("EK CA key is %T", s.EKCA().Key)
	}
	gotDER, err := x509.MarshalPKCS8PrivateKey(got)
	if err != nil {
		t.Fatalf("marshalling the EK CA key: %v", err)
	}
	wantDER, err := x509.MarshalPKCS8PrivateKey(want)
	if err != nil {
		t.Fatalf("marshalling the derived key: %v", err)
	}
	if !bytes.Equal(gotDER, wantDER) {
		t.Fatal("the EK CA root key does not match DeriveKey(Seed, tpmsim/ekca/root, P-256)")
	}
	if err := s.EKCA().Cert.CheckSignatureFrom(s.EKCA().Cert); err != nil {
		t.Fatal("the EK CA root is not self-signed")
	}
	if len(s.EKCA().Chain) != 0 {
		t.Fatalf("a generated EK CA must have an empty chain, got %d", len(s.EKCA().Chain))
	}
}

// TestEKLimitedToConfiguredAlgs checks EKAlgs selection.
func TestEKLimitedToConfiguredAlgs(t *testing.T) {
	s := newTPM(t, tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}), tpmsim.WithSeed([]byte("one-ek")))
	if s.EKPublic(tpmsim.EKRSA2048) != nil || s.EKCertificate(tpmsim.EKRSA2048) != nil {
		t.Fatal("an EK outside EKAlgs was manufactured")
	}
	if s.EKPublic(tpmsim.EKECCP256) == nil {
		t.Fatal("the configured EK was not manufactured")
	}
	if n := len(s.EKFixtures()); n != 2 {
		t.Fatalf("EKFixtures() returned %d vectors for one EK, want 2", n)
	}
}

// TestCreateLoadAndPrivateArea covers TPM2_Create, TPM2_Load and the private
// area they exchange.
func TestCreateLoadAndPrivateArea(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("create-load")))
	tr := s.Transport()
	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	srkNamed := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}

	child := akTemplate(tpm2.TPMAlgECC)
	child.ObjectAttributes.Restricted = false
	cr, err := (tpm2.Create{
		ParentHandle: srkNamed,
		InPublic:     tpm2.New2B(child),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: []byte("child-password")},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	lr, err := (tpm2.Load{
		ParentHandle: srkNamed,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rp, err := (tpm2.ReadPublic{ObjectHandle: lr.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic: %v", err)
	}
	if !bytes.Equal(rp.Name.Buffer, lr.Name.Buffer) {
		t.Fatal("the loaded name does not match the create name")
	}
	// The loaded key signs, and it requires the password set at Create.
	childNamed := tpm2.NamedHandle{Handle: lr.ObjectHandle, Name: lr.Name}
	h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("payload")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	_, err = (tpm2.Sign{KeyHandle: childNamed, Digest: tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer}, Validation: h.Validation}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCAuthFail) {
		t.Fatalf("Sign with no password: %v, want TPM_RC_AUTH_FAIL", err)
	}
	if _, err := (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: lr.ObjectHandle, Name: lr.Name, Auth: tpm2.PasswordAuth([]byte("child-password"))},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(tr); err != nil {
		t.Fatalf("Sign with the password: %v", err)
	}
	// A tampered private area is refused.
	badPrivate := tpm2.TPM2BPrivate{Buffer: append([]byte(nil), cr.OutPrivate.Buffer...)}
	badPrivate.Buffer[len(badPrivate.Buffer)-1] ^= 0xff
	if _, err := (tpm2.Load{ParentHandle: srkNamed, InPrivate: badPrivate, InPublic: cr.OutPublic}).Execute(tr); err == nil {
		t.Fatal("Load accepted a tampered private area")
	}
	// A private area from a different public area is refused.
	other := akTemplate(tpm2.TPMAlgRSA)
	other.ObjectAttributes.Restricted = false
	if _, err := (tpm2.Load{ParentHandle: srkNamed, InPrivate: cr.OutPrivate, InPublic: tpm2.New2B(other)}).Execute(tr); err == nil {
		t.Fatal("Load accepted a mismatched private area")
	}
}

// TestSigningSchemes covers RSASSA-PSS and an explicit ECDSA scheme.
func TestSigningSchemes(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("schemes")))
	tr := s.Transport()

	pss := akTemplate(tpm2.TPMAlgRSA)
	pss.ObjectAttributes.Restricted = false
	p, err := pss.Parameters.RSADetail()
	if err != nil {
		t.Fatalf("RSADetail: %v", err)
	}
	p.Scheme = tpm2.TPMTRSAScheme{
		Scheme:  tpm2.TPMAlgRSAPSS,
		Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256}),
	}
	pss.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, p)
	key := createPrimary(t, tr, tpm2.TPMRHOwner, pss)
	named := tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}
	digest := sha256.Sum256([]byte("pss payload"))
	sig, err := (tpm2.Sign{
		KeyHandle:  named,
		Digest:     tpm2.TPM2BDigest{Buffer: digest[:]},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Sign with the default RSASSA-PSS scheme: %v", err)
	}
	rs, err := sig.Signature.Signature.RSAPSS()
	if err != nil {
		t.Fatalf("RSAPSS signature: %v", err)
	}
	pub, err := tpm2.Pub(*mustContents(key))
	if err != nil {
		t.Fatalf("Pub: %v", err)
	}
	if err := rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, digest[:], rs.Sig.Buffer, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Fatalf("RSASSA-PSS signature does not verify: %v", err)
	}
	// A scheme that does not match the key is refused.
	if _, err := (tpm2.Sign{
		KeyHandle:  named,
		Digest:     tpm2.TPM2BDigest{Buffer: digest[:]},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256})},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCScheme) {
		t.Fatalf("Sign with an ECDSA scheme on an RSA key: %v, want TPM_RC_SCHEME", err)
	}
	// A digest of the wrong length for an unrestricted key is refused.
	if _, err := (tpm2.Sign{
		KeyHandle:  named,
		Digest:     tpm2.TPM2BDigest{Buffer: []byte("short")},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("Sign with a short digest: %v, want TPM_RC_SIZE", err)
	}
}

// TestOptionsAndVendor covers the option fields not exercised elsewhere.
func TestOptionsAndVendor(t *testing.T) {
	// A supplied EK CA with a chain above it.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	root := selfSignedCA(t, rootKey, "root", true)
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("intermediate key: %v", err)
	}
	inter := issuedCA(t, interKey, rootKey, root, "intermediate")
	ca := &tpmsim.CA{Cert: inter, Key: interKey, Chain: []*x509.Certificate{root}}

	vendor := tpmsim.Vendor{Manufacturer: "ACME", Model: "vTPM", FirmwareVersion: 0x0002000300040005, SpecRevision: 160}
	s := newTPM(t, tpmsim.WithEKCA(ca), tpmsim.WithVendor(vendor), tpmsim.WithMaxSessions(2), tpmsim.WithSeed([]byte("options")))
	if s.EKCA().Cert != inter || len(s.EKCA().Chain) != 1 {
		t.Fatal("the supplied EK CA was not used as given")
	}
	cert, err := x509.ParseCertificate(s.EKCertificate(tpmsim.EKRSA2048))
	if err != nil {
		t.Fatalf("EK certificate: %v", err)
	}
	leaf := *cert
	leaf.UnhandledCriticalExtensions = nil
	interPool := x509.NewCertPool()
	interPool.AddCert(inter)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: rootsOf(ca), Intermediates: interPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, CurrentTime: cert.NotBefore}); err != nil {
		t.Fatalf("the EK certificate does not chain to the supplied CA: %v", err)
	}
	mfr, model, version := parseSAN(t, sanExtension(t, cert))
	if mfr != "id:41434D45" || model != "vTPM" || version != "id:00020003" {
		t.Fatalf("SAN %q/%q/%q", mfr, model, version)
	}
	// The fixtures carry the intermediate as the chain and the root as the anchor.
	for _, v := range s.EKFixtures() {
		if len(v.Chain) != 1 || !bytes.Equal(v.Chain[0], inter.Raw) {
			t.Fatalf("%s: chain %d", v.Algorithm, len(v.Chain))
		}
		if len(v.Roots) != 1 || !bytes.Equal(v.Roots[0], root.Raw) {
			t.Fatalf("%s: roots", v.Algorithm)
		}
	}
	// WithMaxSessions is enforced.
	tr := s.Transport()
	var sessions []tpm2.TPMHandle
	for i := 0; i < 2; i++ {
		r, err := (tpm2.StartAuthSession{
			TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
			NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
			SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
			AuthHash: tpm2.TPMAlgSHA256,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("StartAuthSession %d: %v", i, err)
		}
		sessions = append(sessions, r.SessionHandle)
	}
	if _, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSessionMemory) {
		t.Fatalf("the third session: %v, want TPM_RC_SESSION_MEMORY", err)
	}
	for _, h := range sessions {
		if _, err := (tpm2.FlushContext{FlushHandle: h}).Execute(tr); err != nil {
			t.Fatalf("FlushContext: %v", err)
		}
	}
}

func sanExtension(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	for _, e := range cert.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return e.Value
		}
	}
	t.Fatal("no subjectAltName")
	return nil
}

func selfSignedCA(t *testing.T, key crypto.Signer, cn string, isCA bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("self-signed CA: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the CA: %v", err)
	}
	return c
}

func issuedCA(t *testing.T, key crypto.Signer, parentKey crypto.Signer, parent *x509.Certificate, cn string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{5, 6, 7, 8},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatalf("issued CA: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the issued CA: %v", err)
	}
	return c
}

// TestDeriveKeyKinds checks the shared derivation for every kind it supports.
func TestDeriveKeyKinds(t *testing.T) {
	seed := []byte("derive-kinds")
	for _, kind := range []string{"P-256", "P-384", "P-521", "Ed25519", "X25519", "RSA-2048"} {
		a, err := tpmsim.DeriveKey(seed, "label/"+kind, kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		b, err := tpmsim.DeriveKey(seed, "label/"+kind, kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		c, err := tpmsim.DeriveKey(seed, "other-label", kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if !samePublic(a, b) {
			t.Errorf("%s: the same seed and label gave different keys", kind)
		}
		if samePublic(a, c) {
			t.Errorf("%s: a different label gave the same key", kind)
		}
	}
	if _, err := tpmsim.DeriveKey(seed, "x", "not-a-kind"); err == nil {
		t.Fatal("DeriveKey accepted an unknown kind")
	}
}

// samePublic compares two derived keys by their marshalled public part, so it
// works for every kind DeriveKey supports.
func samePublic(a, b any) bool {
	ap, err := x509.MarshalPKIXPublicKey(publicOf(a))
	if err != nil {
		return false
	}
	bp, err := x509.MarshalPKIXPublicKey(publicOf(b))
	if err != nil {
		return false
	}
	return bytes.Equal(ap, bp)
}

func publicOf(k any) crypto.PublicKey {
	switch v := k.(type) {
	case crypto.Signer:
		return v.Public()
	case *ecdh.PrivateKey:
		return v.PublicKey()
	case ecdh.PrivateKey:
		return v.PublicKey()
	}
	return nil
}
