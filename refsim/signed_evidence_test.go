package refsim

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func signedEvidenceAttest(t *testing.T, b tpm2.TPM2BAttest) ([]byte, *tpm2.TPMSAttest) {
	t.Helper()
	raw := tpm2.Marshal(b)
	if len(raw) < 2 {
		t.Fatalf("TPM2B_ATTEST is %d bytes", len(raw))
	}
	attest := raw[2:]
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	return attest, at
}

func signedEvidenceExpectFmt1(t *testing.T, err error, want tpm2.TPMRC, handle, parameter int) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	var fe tpm2.TPMFmt1Error
	if !errors.As(err, &fe) {
		t.Fatalf("error %v is not a format-one error", err)
	}
	if handle > 0 {
		if ok, idx := fe.Handle(); !ok || idx != handle {
			t.Fatalf("error %v handle = (%t,%d), want %d", err, ok, idx, handle)
		}
	}
	if parameter > 0 {
		if ok, idx := fe.Parameter(); !ok || idx != parameter {
			t.Fatalf("error %v parameter = (%t,%d), want %d", err, ok, idx, parameter)
		}
	}
}

func signedEvidenceAK(t *testing.T, tr transport.TPM, alg tpm2.TPMAlgID) *tpm2.CreatePrimaryResponse {
	t.Helper()
	key, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(akTemplate(alg)),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary(%v): %v", alg, err)
	}
	return key
}

func signedEvidenceVerify(t *testing.T, key *tpm2.CreatePrimaryResponse, alg tpm2.TPMAlgID, digest []byte, sig tpm2.TPMTSignature) {
	t.Helper()
	pub, err := key.OutPublic.Contents()
	if err != nil {
		t.Fatalf("OutPublic.Contents: %v", err)
	}
	keyPub, err := tpm2.Pub(*pub)
	if err != nil {
		t.Fatalf("Pub: %v", err)
	}
	switch alg {
	case tpm2.TPMAlgECC:
		es, err := sig.Signature.ECDSA()
		k, ok := keyPub.(*ecdsa.PublicKey)
		if err != nil || !ok || sig.SigAlg != tpm2.TPMAlgECDSA || es.Hash != tpm2.TPMAlgSHA256 {
			t.Fatalf("expected ECDSA/SHA-256 signature for %T, got scheme %#x: %v", keyPub, sig.SigAlg, err)
		}
		r := new(big.Int).SetBytes(es.SignatureR.Buffer)
		ss := new(big.Int).SetBytes(es.SignatureS.Buffer)
		if !ecdsa.Verify(k, digest, r, ss) {
			t.Fatal("ECDSA signature does not verify")
		}
	case tpm2.TPMAlgRSA:
		rs, err := sig.Signature.RSASSA()
		k, ok := keyPub.(*rsa.PublicKey)
		if err != nil || !ok || sig.SigAlg != tpm2.TPMAlgRSASSA || rs.Hash != tpm2.TPMAlgSHA256 {
			t.Fatalf("expected RSASSA/SHA-256 signature for %T, got scheme %#x: %v", keyPub, sig.SigAlg, err)
		}
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, rs.Sig.Buffer); err != nil {
			t.Fatalf("RSA signature: %v", err)
		}
	default:
		t.Fatalf("unexpected key algorithm %v", alg)
	}
}

func signedEvidenceReadPublic(t *testing.T, tr transport.TPM, key *tpm2.CreatePrimaryResponse) tpm2.ReadPublicResponse {
	t.Helper()
	read, err := (tpm2.ReadPublic{ObjectHandle: key.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadPublic: %v", err)
	}
	return *read
}

func TestSignedEvidenceCertifyCreation(t *testing.T) {
	const qualifying = "signed-evidence-certify-creation"
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			for _, tc := range []struct {
				name string
				alg  tpm2.TPMAlgID
			}{
				{"ecc", tpm2.TPMAlgECC},
				{"rsa", tpm2.TPMAlgRSA},
			} {
				t.Run(tc.name, func(t *testing.T) {
					key := signedEvidenceAK(t, tr, tc.alg)
					read := signedEvidenceReadPublic(t, tr, key)
					in := tpm2.CertifyCreation{
						SignHandle: tpm2.AuthHandle{
							Handle: key.ObjectHandle,
							Name:   key.Name,
							Auth:   tpm2.PasswordAuth(nil),
						},
						ObjectHandle:   tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
						QualifyingData: tpm2.TPM2BData{Buffer: []byte(qualifying)},
						CreationHash:   key.CreationHash,
						InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
						CreationTicket: key.CreationTicket,
					}
					rsp, err := in.Execute(tr)
					if err != nil {
						t.Fatalf("CertifyCreation: %v", err)
					}
					attest, at := signedEvidenceAttest(t, rsp.CertifyInfo)
					if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestCreation {
						t.Fatalf("magic/type = 0x%x/0x%x, want creation attestation", at.Magic, at.Type)
					}
					if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
						t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
					}
					if !bytes.Equal(at.ExtraData.Buffer, []byte(qualifying)) {
						t.Fatalf("extraData = %q, want %q", at.ExtraData.Buffer, qualifying)
					}
					ci, err := at.Attested.Creation()
					if err != nil {
						t.Fatalf("creation attestation: %v", err)
					}
					if !bytes.Equal(ci.ObjectName.Buffer, key.Name.Buffer) {
						t.Fatalf("objectName = %x, want %x", ci.ObjectName.Buffer, key.Name.Buffer)
					}
					if !bytes.Equal(ci.CreationHash.Buffer, key.CreationHash.Buffer) {
						t.Fatalf("creationHash = %x, want %x", ci.CreationHash.Buffer, key.CreationHash.Buffer)
					}
					sum := sha256.Sum256(attest)
					signedEvidenceVerify(t, key, tc.alg, sum[:], rsp.Signature)

					bad := in
					bad.CreationTicket.Digest = tpm2.TPM2BDigest{
						Buffer: append([]byte(nil), key.CreationTicket.Digest.Buffer...),
					}
					bad.CreationTicket.Digest.Buffer[0] ^= 0x01
					_, err = bad.Execute(tr)
					signedEvidenceExpectFmt1(t, err, tpm2.TPMRCTicket, 0, 4)

					// The checked key remains usable and unchanged after the refusal.
					if again := signedEvidenceReadPublic(t, tr, key); !bytes.Equal(again.Name.Buffer, key.Name.Buffer) {
						t.Fatalf("ReadPublic name = %x, want %x", again.Name.Buffer, key.Name.Buffer)
					}
				})
			}
		})
	}
}

func TestSignedEvidenceGetTime(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const qualifying = "signed-evidence-get-time"
			for _, tc := range []struct {
				name string
				alg  tpm2.TPMAlgID
			}{
				{"ecc", tpm2.TPMAlgECC},
				{"rsa", tpm2.TPMAlgRSA},
			} {
				t.Run(tc.name, func(t *testing.T) {
					key := signedEvidenceAK(t, tr, tc.alg)
					read := signedEvidenceReadPublic(t, tr, key)
					before, err := (tpm2.ReadClock{}).Execute(tr)
					if err != nil {
						t.Fatalf("ReadClock before: %v", err)
					}
					rsp, err := (tpm2.GetTime{
						PrivacyAdminHandle: tpm2.TPMRHEndorsement,
						SignHandle: tpm2.AuthHandle{
							Handle: key.ObjectHandle,
							Name:   key.Name,
							Auth:   tpm2.PasswordAuth(nil),
						},
						QualifyingData: tpm2.TPM2BData{Buffer: []byte(qualifying)},
						InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
					}).Execute(tr)
					if err != nil {
						t.Fatalf("GetTime: %v", err)
					}
					attest, at := signedEvidenceAttest(t, rsp.TimeInfo)
					if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestTime {
						t.Fatalf("magic/type = 0x%x/0x%x, want time attestation", at.Magic, at.Type)
					}
					if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
						t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
					}
					if !bytes.Equal(at.ExtraData.Buffer, []byte(qualifying)) {
						t.Fatalf("extraData = %q, want %q", at.ExtraData.Buffer, qualifying)
					}
					ti, err := at.Attested.Time()
					if err != nil {
						t.Fatalf("time attestation: %v", err)
					}
					after, err := (tpm2.ReadClock{}).Execute(tr)
					if err != nil {
						t.Fatalf("ReadClock after: %v", err)
					}
					if ti.Time.Time < before.CurrentTime.Time || ti.Time.Time > after.CurrentTime.Time {
						t.Fatalf("attested time %d outside ReadClock bounds %d..%d", ti.Time.Time, before.CurrentTime.Time, after.CurrentTime.Time)
					}
					if ti.Time.ClockInfo.Clock != ti.Time.Time ||
						ti.Time.ClockInfo.ResetCount != before.CurrentTime.ClockInfo.ResetCount ||
						ti.Time.ClockInfo.RestartCount != before.CurrentTime.ClockInfo.RestartCount ||
						!ti.Time.ClockInfo.Safe {
						t.Fatalf("attested clock info %+v does not match time %d and ReadClock %+v", ti.Time.ClockInfo, ti.Time.Time, before.CurrentTime.ClockInfo)
					}
					if ti.Time.ClockInfo.ResetCount != after.CurrentTime.ClockInfo.ResetCount ||
						ti.Time.ClockInfo.RestartCount != after.CurrentTime.ClockInfo.RestartCount ||
						ti.Time.ClockInfo.Safe != after.CurrentTime.ClockInfo.Safe {
						t.Fatalf("attested clock info %+v and ReadClock %+v disagree", ti.Time.ClockInfo, after.CurrentTime.ClockInfo)
					}
					if ti.FirmwareVersion != at.FirmwareVersion {
						t.Fatalf("firmware versions = attested 0x%x, common 0x%x", ti.FirmwareVersion, at.FirmwareVersion)
					}
					sum := sha256.Sum256(attest)
					signedEvidenceVerify(t, key, tc.alg, sum[:], rsp.Signature)

					// Only the endorsement hierarchy may act as privacy administrator.
					_, err = (tpm2.GetTime{
						PrivacyAdminHandle: tpm2.TPMRHOwner,
						SignHandle: tpm2.AuthHandle{
							Handle: key.ObjectHandle,
							Name:   key.Name,
							Auth:   tpm2.PasswordAuth(nil),
						},
					}).Execute(tr)
					signedEvidenceExpectFmt1(t, err, tpm2.TPMRCValue, 1, 0)
				})
			}
		})
	}
}

func TestSignedEvidenceGetSessionAuditDigest(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			key := signedEvidenceAK(t, tr, tpm2.TPMAlgECC)
			read := signedEvidenceReadPublic(t, tr, key)
			sess, cleanup, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, tpm2.Audit())
			if err != nil {
				t.Fatalf("HMACSession(Audit): %v", err)
			}
			defer cleanup()
			host, err := tpm2.NewAudit(tpm2.TPMAlgSHA256)
			if err != nil {
				t.Fatalf("NewAudit: %v", err)
			}
			for _, prop := range []tpm2.TPMPT{tpm2.TPMPTManufacturer, tpm2.TPMPTFamilyIndicator} {
				cmd := tpm2.GetCapability{
					Capability:    tpm2.TPMCapTPMProperties,
					Property:      uint32(prop),
					PropertyCount: 1,
				}
				capRsp, err := cmd.Execute(tr, sess)
				if err != nil {
					t.Fatalf("audited GetCapability(%v): %v", prop, err)
				}
				if err := tpm2.AuditCommand(host, cmd, capRsp); err != nil {
					t.Fatalf("AuditCommand(%v): %v", prop, err)
				}
			}

			const qualifying = "signed-evidence-session-audit"
			query := tpm2.GetSessionAuditDigest{
				PrivacyAdminHandle: tpm2.TPMRHEndorsement,
				SignHandle: tpm2.AuthHandle{
					Handle: key.ObjectHandle,
					Name:   key.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				SessionHandle:  sess.Handle(),
				QualifyingData: tpm2.TPM2BData{Buffer: []byte(qualifying)},
				InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			}
			rsp, err := query.Execute(tr)
			if err != nil {
				t.Fatalf("GetSessionAuditDigest: %v", err)
			}
			attest, at := signedEvidenceAttest(t, rsp.AuditInfo)
			if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestSessionAudit {
				t.Fatalf("magic/type = 0x%x/0x%x, want session audit", at.Magic, at.Type)
			}
			if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
				t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
			}
			if !bytes.Equal(at.ExtraData.Buffer, []byte(qualifying)) {
				t.Fatalf("extraData = %q, want %q", at.ExtraData.Buffer, qualifying)
			}
			aud, err := at.Attested.SessionAudit()
			if err != nil {
				t.Fatalf("session audit attestation: %v", err)
			}
			if !aud.ExclusiveSession {
				t.Fatal("first audit query is not exclusive")
			}
			if !bytes.Equal(aud.SessionDigest.Buffer, host.Digest()) {
				t.Fatalf("session digest = %x, want host digest %x", aud.SessionDigest.Buffer, host.Digest())
			}
			sum := sha256.Sum256(attest)
			signedEvidenceVerify(t, key, tpm2.TPMAlgECC, sum[:], rsp.Signature)

			// The query itself is not audited. Its next invocation clears
			// exclusivity without changing the host digest.
			again, err := query.Execute(tr)
			if err != nil {
				t.Fatalf("second GetSessionAuditDigest: %v", err)
			}
			againAttest, againAt := signedEvidenceAttest(t, again.AuditInfo)
			againAud, err := againAt.Attested.SessionAudit()
			if err != nil {
				t.Fatalf("second session audit attestation: %v", err)
			}
			if againAud.ExclusiveSession {
				t.Fatal("second audit query kept exclusivity")
			}
			if !bytes.Equal(againAud.SessionDigest.Buffer, host.Digest()) {
				t.Fatalf("second session digest = %x, want host digest %x", againAud.SessionDigest.Buffer, host.Digest())
			}
			sum = sha256.Sum256(againAttest)
			signedEvidenceVerify(t, key, tpm2.TPMAlgECC, sum[:], again.Signature)

			// A non-audit HMAC session cannot supply a session audit digest.
			nonAudit, nonAuditCleanup, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16)
			if err != nil {
				t.Fatalf("HMACSession: %v", err)
			}
			defer nonAuditCleanup()
			bad := query
			bad.SessionHandle = nonAudit.Handle()
			_, err = bad.Execute(tr)
			signedEvidenceExpectFmt1(t, err, tpm2.TPMRCType, 3, 0)
		})
	}
}
