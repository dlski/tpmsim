package conformance_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func auditTestAttrsByte(a tpm2.TPMASession) byte {
	var b byte
	if a.ContinueSession {
		b |= 1 << 0
	}
	if a.AuditExclusive {
		b |= 1 << 1
	}
	if a.AuditReset {
		b |= 1 << 2
	}
	if a.Decrypt {
		b |= 1 << 5
	}
	if a.Encrypt {
		b |= 1 << 6
	}
	if a.Audit {
		b |= 1 << 7
	}
	return b
}

// auditTestSession is a minimal SHA-256 HMAC audit client for attributes that
// go-tpm's convenience options do not expose, such as auditReset. It assumes
// an unbound, unsalted session with an empty entity auth value.
type auditTestSession struct {
	handle      tpm2.TPMHandle
	nonceCaller []byte
	nonceTPM    tpm2.TPM2BNonce
	attrs       tpm2.TPMASession
}

func (s *auditTestSession) Init(transport.TPM) error           { return nil }
func (s *auditTestSession) CleanupFailure(transport.TPM) error { return nil }
func (s *auditTestSession) NonceTPM() tpm2.TPM2BNonce          { return s.nonceTPM }
func (s *auditTestSession) NewNonceCaller() error              { return nil }
func (s *auditTestSession) IsEncryption() bool                 { return false }
func (s *auditTestSession) IsDecryption() bool                 { return false }
func (s *auditTestSession) Encrypt([]byte) error               { return nil }
func (s *auditTestSession) Decrypt([]byte) error               { return nil }
func (s *auditTestSession) Handle() tpm2.TPMHandle             { return s.handle }

func (s *auditTestSession) Authorize(cc tpm2.TPMCC, parms, addNonces []byte, names []tpm2.TPM2BName, _ int) (*tpm2.TPMSAuthCommand, error) {
	h := sha256.New()
	var ccBuf [4]byte
	binary.BigEndian.PutUint32(ccBuf[:], uint32(cc))
	h.Write(ccBuf[:])
	for _, name := range names {
		h.Write(name.Buffer)
	}
	h.Write(parms)
	cpHash := h.Sum(nil)
	mac := hmac.New(sha256.New, nil)
	mac.Write(cpHash)
	mac.Write(s.nonceCaller)
	mac.Write(s.nonceTPM.Buffer)
	mac.Write(addNonces)
	mac.Write([]byte{auditTestAttrsByte(s.attrs)})
	return &tpm2.TPMSAuthCommand{
		Handle:        s.handle,
		Nonce:         tpm2.TPM2BNonce{Buffer: s.nonceCaller},
		Attributes:    s.attrs,
		Authorization: tpm2.TPM2BData{Buffer: mac.Sum(nil)},
	}, nil
}

func (s *auditTestSession) Validate(_ tpm2.TPMRC, _ tpm2.TPMCC, _ []byte, _ []tpm2.TPM2BName, _ int, auth *tpm2.TPMSAuthResponse) error {
	s.nonceTPM = auth.Nonce
	if !auth.Attributes.ContinueSession {
		s.handle = tpm2.TPMRHNull
	}
	return nil
}

func newAuditTestSession(t *testing.T, tr transport.TPM, attrs tpm2.TPMASession) *auditTestSession {
	t.Helper()
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	rsp, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: nonce},
		SessionType: tpm2.TPMSEHMAC,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession(audit): %v", err)
	}
	return &auditTestSession{
		handle:      rsp.SessionHandle,
		nonceCaller: nonce,
		nonceTPM:    rsp.NonceTPM,
		attrs:       attrs,
	}
}

func auditTestQuery(t *testing.T, tr transport.TPM, signer *tpm2.CreatePrimaryResponse, session tpm2.TPMHandle) tpm2.TPMSAttest {
	t.Helper()
	query := tpm2.GetSessionAuditDigest{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: signer.ObjectHandle,
			Name:   signer.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SessionHandle: session,
		InScheme:      tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}
	rsp, err := query.Execute(tr)
	if err != nil {
		t.Fatalf("GetSessionAuditDigest: %v", err)
	}
	attest := attestExtraAttestBytes(t, rsp.AuditInfo)
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	sum := sha256.Sum256(attest)
	if err := verifySignature(nil, nil, signer, tpm2.TPMAlgECC, sum[:], rsp.Signature); err != nil {
		t.Fatalf("GetSessionAuditDigest signature: %v", err)
	}
	return *at
}

func TestSessionAuditDigestHostParity(t *testing.T) {
	s := openBasicPlatform(t,
		tpmsim.WithSeed([]byte("audit-session-host-parity")),
		tpmsim.WithMaxObjects(8),
	)
	tr := s.Transport()
	signer := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	read, err := (tpm2.ReadPublic{ObjectHandle: signer.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic: %v", err)
	}

	sess, cleanup, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, tpm2.Audit())
	if err != nil {
		t.Fatalf("HMACSession(Audit): %v", err)
	}
	defer cleanup()

	host, err := tpm2.NewAudit(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewAudit: %v", err)
	}
	first := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}
	firstRsp, err := first.Execute(tr, sess)
	if err != nil {
		t.Fatalf("audited GetCapability 1: %v", err)
	}
	if err := tpm2.AuditCommand(host, first, firstRsp); err != nil {
		t.Fatalf("AuditCommand 1: %v", err)
	}
	second := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTFamilyIndicator),
		PropertyCount: 1,
	}
	secondRsp, err := second.Execute(tr, sess)
	if err != nil {
		t.Fatalf("audited GetCapability 2: %v", err)
	}
	if err := tpm2.AuditCommand(host, second, secondRsp); err != nil {
		t.Fatalf("AuditCommand 2: %v", err)
	}

	qualifying := []byte("session-audit-qualifying")
	query := tpm2.GetSessionAuditDigest{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: signer.ObjectHandle,
			Name:   signer.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SessionHandle:  sess.Handle(),
		QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}
	rsp, err := query.Execute(tr)
	if err != nil {
		t.Fatalf("GetSessionAuditDigest: %v", err)
	}
	attest := attestExtraAttestBytes(t, rsp.AuditInfo)
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestSessionAudit {
		t.Fatalf("magic/type = 0x%x/0x%x, want session audit", at.Magic, at.Type)
	}
	if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
		t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
	}
	if !bytes.Equal(at.ExtraData.Buffer, qualifying) {
		t.Fatalf("extraData = %x, want %x", at.ExtraData.Buffer, qualifying)
	}
	aud, err := at.Attested.SessionAudit()
	if err != nil {
		t.Fatalf("session audit attestation: %v", err)
	}
	if !aud.ExclusiveSession {
		t.Fatalf("first audit query is not exclusive")
	}
	if !bytes.Equal(aud.SessionDigest.Buffer, host.Digest()) {
		t.Fatalf("session digest = %x, want host digest %x", aud.SessionDigest.Buffer, host.Digest())
	}
	sum := sha256.Sum256(attest)
	if err := verifySignature(nil, nil, signer, tpm2.TPMAlgECC, sum[:], rsp.Signature); err != nil {
		t.Fatalf("GetSessionAuditDigest signature: %v", err)
	}

	// The query command carries no audit session, so it clears exclusivity but
	// does not change the audit digest.
	secondAt := auditTestQuery(t, tr, signer, sess.Handle())
	secondAud, err := secondAt.Attested.SessionAudit()
	if err != nil {
		t.Fatalf("second session audit attestation: %v", err)
	}
	if secondAud.ExclusiveSession {
		t.Fatalf("query command did not clear exclusivity")
	}
	if !bytes.Equal(secondAud.SessionDigest.Buffer, host.Digest()) {
		t.Fatalf("second session digest = %x, want unchanged %x", secondAud.SessionDigest.Buffer, host.Digest())
	}

	// A NULL sign handle still produces the session audit attestation with a
	// null signature and TPM_RH_NULL as the signer name.
	nullQuery := query
	nullQuery.SignHandle = tpm2.TPMRHNull
	nullRsp, err := nullQuery.Execute(tr)
	if err != nil {
		t.Fatalf("GetSessionAuditDigest(NULL): %v", err)
	}
	if nullRsp.Signature.SigAlg != tpm2.TPMAlgNull {
		t.Fatalf("NULL signer sigAlg = 0x%x, want TPM_ALG_NULL", nullRsp.Signature.SigAlg)
	}
	nullAt, err := tpm2.Unmarshal[tpm2.TPMSAttest](attestExtraAttestBytes(t, nullRsp.AuditInfo))
	if err != nil {
		t.Fatalf("NULL TPMS_ATTEST: %v", err)
	}
	if !bytes.Equal(nullAt.QualifiedSigner.Buffer, attestExtraHandleName(tpm2.TPMRHNull)) {
		t.Fatalf("NULL signer name = %x", nullAt.QualifiedSigner.Buffer)
	}
}

func TestSessionAuditAuthorizedHMAC(t *testing.T) {
	s := openBasicPlatform(t,
		tpmsim.WithSeed([]byte("audit-session-authorized-hmac")),
		tpmsim.WithMaxObjects(8),
	)
	tr := s.Transport()
	key := createPrimary(t, tr, tpm2.TPMRHOwner, signTemplate(tpm2.TPMAlgECC))
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))

	sess, cleanup, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, tpm2.Audit())
	if err != nil {
		t.Fatalf("HMACSession(Audit): %v", err)
	}
	defer cleanup()

	digest := sha256.Sum256([]byte("audited signing payload"))
	signCmd := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: key.ObjectHandle,
			Name:   key.Name,
			Auth:   sess,
		},
		Digest:   tpm2.TPM2BDigest{Buffer: digest[:]},
		InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}
	signRsp, err := signCmd.Execute(tr)
	if err != nil {
		t.Fatalf("audited Sign: %v", err)
	}
	host, err := tpm2.NewAudit(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewAudit: %v", err)
	}
	if err := tpm2.AuditCommand(host, signCmd, signRsp); err != nil {
		t.Fatalf("AuditCommand(Sign): %v", err)
	}

	at := auditTestQuery(t, tr, ak, sess.Handle())
	aud, err := at.Attested.SessionAudit()
	if err != nil {
		t.Fatalf("session audit attestation: %v", err)
	}
	if !bytes.Equal(aud.SessionDigest.Buffer, host.Digest()) {
		t.Fatalf("authorized HMAC audit digest = %x, want %x", aud.SessionDigest.Buffer, host.Digest())
	}
}

func TestSessionAuditResetAndExclusive(t *testing.T) {
	s := openBasicPlatform(t,
		tpmsim.WithSeed([]byte("audit-session-reset-exclusive")),
		tpmsim.WithMaxObjects(8),
	)
	tr := s.Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))

	// auditReset initializes the digest to zero before extending it with only
	// this command, and also grants exclusive status.
	raw := newAuditTestSession(t, tr, tpm2.TPMASession{ContinueSession: true, Audit: true})
	first := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}
	if _, err := first.Execute(tr, raw); err != nil {
		t.Fatalf("first audited command: %v", err)
	}
	reset := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTFamilyIndicator),
		PropertyCount: 1,
	}
	raw.attrs.AuditReset = true
	resetRsp, err := reset.Execute(tr, raw)
	if err != nil {
		t.Fatalf("auditReset command: %v", err)
	}
	raw.attrs.AuditReset = false
	hostReset, err := tpm2.NewAudit(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewAudit: %v", err)
	}
	if err := tpm2.AuditCommand(hostReset, reset, resetRsp); err != nil {
		t.Fatalf("AuditCommand(reset): %v", err)
	}
	at := auditTestQuery(t, tr, ak, raw.handle)
	aud, err := at.Attested.SessionAudit()
	if err != nil {
		t.Fatalf("session audit attestation: %v", err)
	}
	if !aud.ExclusiveSession {
		t.Fatalf("auditReset session did not become exclusive")
	}
	if !bytes.Equal(aud.SessionDigest.Buffer, hostReset.Digest()) {
		t.Fatalf("reset digest = %x, want %x", aud.SessionDigest.Buffer, hostReset.Digest())
	}

	// A second active audit session can take exclusivity on first use. The
	// previous exclusive session then fails an auditExclusive request with the
	// FMT0 TPM_RC_EXCLUSIVE code.
	s2 := openBasicPlatform(t,
		tpmsim.WithSeed([]byte("audit-session-exclusive-two")),
		tpmsim.WithMaxObjects(8),
	)
	tr2 := s2.Transport()
	ak2 := createPrimary(t, tr2, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	sess1 := newAuditTestSession(t, tr2, tpm2.TPMASession{ContinueSession: true, Audit: true})
	sess2 := newAuditTestSession(t, tr2, tpm2.TPMASession{ContinueSession: true, Audit: true})
	capCmd := func(p tpm2.TPMPT) tpm2.GetCapability {
		return tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(p), PropertyCount: 1}
	}
	if _, err := capCmd(tpm2.TPMPTManufacturer).Execute(tr2, sess1); err != nil {
		t.Fatalf("sess1 first audit: %v", err)
	}
	sess2.attrs.AuditExclusive = true
	if _, err := capCmd(tpm2.TPMPTFamilyIndicator).Execute(tr2, sess2); err != nil {
		t.Fatalf("sess2 first exclusive audit: %v", err)
	}
	sess1.attrs.AuditExclusive = true
	if _, err := capCmd(tpm2.TPMPTLevel).Execute(tr2, sess1); !errors.Is(err, tpm2.TPMRCExclusive) {
		t.Fatalf("non-exclusive audit request: err=%v, want TPM_RC_EXCLUSIVE", err)
	}
	// auditReset bypasses the exclusivity check and resets the digest.
	sess1.attrs.AuditReset = true
	reset2 := capCmd(tpm2.TPMPTRevision)
	reset2Rsp, err := reset2.Execute(tr2, sess1)
	if err != nil {
		t.Fatalf("sess1 auditReset while non-exclusive: %v", err)
	}
	sess1.attrs.AuditReset = false
	host2, err := tpm2.NewAudit(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewAudit: %v", err)
	}
	if err := tpm2.AuditCommand(host2, reset2, reset2Rsp); err != nil {
		t.Fatalf("AuditCommand(reset2): %v", err)
	}
	at2 := auditTestQuery(t, tr2, ak2, sess1.handle)
	aud2, err := at2.Attested.SessionAudit()
	if err != nil {
		t.Fatalf("session audit attestation 2: %v", err)
	}
	if !aud2.ExclusiveSession {
		t.Fatalf("auditReset did not reclaim exclusivity")
	}
	if !bytes.Equal(aud2.SessionDigest.Buffer, host2.Digest()) {
		t.Fatalf("reset2 digest = %x, want %x", aud2.SessionDigest.Buffer, host2.Digest())
	}
}

func TestSessionAuditDigestRefusals(t *testing.T) {
	s := openBasicPlatform(t,
		tpmsim.WithSeed([]byte("audit-session-refusals")),
		tpmsim.WithMaxObjects(8),
	)
	tr := s.Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))

	nonAudit, cleanup, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		t.Fatalf("HMACSession: %v", err)
	}
	defer cleanup()
	_, err = (tpm2.GetSessionAuditDigest{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: ak.ObjectHandle,
			Name:   ak.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SessionHandle: nonAudit.Handle(),
		InScheme:      tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCType, 3, 0)

	policy := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	_, err = (tpm2.GetSessionAuditDigest{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: ak.ObjectHandle,
			Name:   ak.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SessionHandle: policy,
		InScheme:      tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCValue, 3, 0)

	_, err = (tpm2.GetSessionAuditDigest{
		PrivacyAdminHandle: tpm2.TPMRHOwner,
		SignHandle: tpm2.AuthHandle{
			Handle: ak.ObjectHandle,
			Name:   ak.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SessionHandle: nonAudit.Handle(),
		InScheme:      tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCValue, 1, 0)
}
