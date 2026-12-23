package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// attestExtraExpectError checks both the canonical TPM_RC and, when nonzero,
// the FMT1 handle or parameter index of a refusal.
func attestExtraExpectError(t *testing.T, err error, want tpm2.TPMRC, handle, parameter int) {
	t.Helper()
	if err == nil {
		t.Fatalf("command succeeded, want %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	var f tpm2.TPMFmt1Error
	if !errors.As(err, &f) {
		t.Fatalf("error %v is not a FMT1 error", err)
	}
	if handle > 0 {
		ok, idx := f.Handle()
		if !ok || idx != handle {
			t.Fatalf("error %v handle = (%v,%d), want %d", err, ok, idx, handle)
		}
	}
	if parameter > 0 {
		ok, idx := f.Parameter()
		if !ok || idx != parameter {
			t.Fatalf("error %v parameter = (%v,%d), want %d", err, ok, idx, parameter)
		}
	}
}

func attestExtraHandleName(h tpm2.TPMHandle) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(h))
	return b
}

func attestExtraAttestBytes(t *testing.T, b tpm2.TPM2BAttest) []byte {
	t.Helper()
	raw := tpm2.Marshal(b)
	if len(raw) < 2 {
		t.Fatalf("TPM2B_ATTEST is %d bytes", len(raw))
	}
	return raw[2:]
}

func TestAttestExtraCertifyCreation(t *testing.T) {
	qualifying := []byte("certify-creation-qualifying-data")
	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
	}{
		{"ecc", tpm2.TPMAlgECC},
		{"rsa", tpm2.TPMAlgRSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openBasicPlatform(t,
				tpmsim.WithSeed([]byte("attest-extra-certify-creation-"+tc.name)),
				tpmsim.WithMaxObjects(8),
			)
			tr := s.Transport()
			key := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tc.alg))
			read, err := (tpm2.ReadPublic{ObjectHandle: key.ObjectHandle}).Execute(tr)
			if err != nil {
				t.Fatalf("ReadPublic: %v", err)
			}
			in := tpm2.CertifyCreation{
				SignHandle: tpm2.AuthHandle{
					Handle: key.ObjectHandle,
					Name:   key.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				ObjectHandle:   tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
				QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
				CreationHash:   key.CreationHash,
				InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
				CreationTicket: key.CreationTicket,
			}
			rsp, err := in.Execute(tr)
			if err != nil {
				t.Fatalf("CertifyCreation: %v", err)
			}
			attest := attestExtraAttestBytes(t, rsp.CertifyInfo)
			at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
			if err != nil {
				t.Fatalf("TPMS_ATTEST: %v", err)
			}
			if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestCreation {
				t.Fatalf("magic/type = 0x%x/0x%x, want 0x%x/0x%x",
					at.Magic, at.Type, tpm2.TPMGeneratedValue, tpm2.TPMSTAttestCreation)
			}
			if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
				t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
			}
			if !bytes.Equal(at.ExtraData.Buffer, qualifying) {
				t.Fatalf("extraData = %x, want %x", at.ExtraData.Buffer, qualifying)
			}
			ci, err := at.Attested.Creation()
			if err != nil {
				t.Fatalf("creation attestation: %v", err)
			}
			if !bytes.Equal(ci.ObjectName.Buffer, key.Name.Buffer) {
				t.Fatalf("attested objectName = %x, want %x", ci.ObjectName.Buffer, key.Name.Buffer)
			}
			if !bytes.Equal(ci.CreationHash.Buffer, key.CreationHash.Buffer) {
				t.Fatalf("attested creationHash = %x, want %x", ci.CreationHash.Buffer, key.CreationHash.Buffer)
			}
			sum := sha256.Sum256(attest)
			if err := verifySignature(s.EKCA(), nil, key, tc.alg, sum[:], rsp.Signature); err != nil {
				t.Fatalf("CertifyCreation signature: %v", err)
			}

			// A NULL sign handle ignores the requested scheme and returns a
			// null signature naming TPM_RH_NULL.
			nullIn := in
			nullIn.SignHandle = tpm2.TPMRHNull
			nullIn.InScheme = tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
			}
			nullRsp, err := nullIn.Execute(tr)
			if err != nil {
				t.Fatalf("CertifyCreation(NULL): %v", err)
			}
			if nullRsp.Signature.SigAlg != tpm2.TPMAlgNull {
				t.Fatalf("NULL signer sigAlg = 0x%x, want TPM_ALG_NULL", nullRsp.Signature.SigAlg)
			}
			nullAt, err := nullRsp.CertifyInfo.Contents()
			if err != nil {
				t.Fatalf("NULL signer TPMS_ATTEST: %v", err)
			}
			if !bytes.Equal(nullAt.QualifiedSigner.Buffer, attestExtraHandleName(tpm2.TPMRHNull)) {
				t.Fatalf("NULL signer qualifiedSigner = %x, want %x",
					nullAt.QualifiedSigner.Buffer, attestExtraHandleName(tpm2.TPMRHNull))
			}
			if !bytes.Equal(nullAt.ExtraData.Buffer, qualifying) {
				t.Fatalf("NULL signer extraData = %x, want %x", nullAt.ExtraData.Buffer, qualifying)
			}
			nullCI, err := nullAt.Attested.Creation()
			if err != nil || !bytes.Equal(nullCI.ObjectName.Buffer, key.Name.Buffer) ||
				!bytes.Equal(nullCI.CreationHash.Buffer, key.CreationHash.Buffer) {
				t.Fatalf("NULL signer creation info = %+v, err=%v", nullCI, err)
			}

			// Creation ticket digest and tag are checked.
			badDigest := in
			badDigest.CreationTicket.Digest = tpm2.TPM2BDigest{
				Buffer: append([]byte(nil), key.CreationTicket.Digest.Buffer...),
			}
			badDigest.CreationTicket.Digest.Buffer[0] ^= 0x01
			_, err = badDigest.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCTicket, 0, 4)

			badTag := in
			badTag.CreationTicket.Tag = tpm2.TPMSTVerified
			_, err = badTag.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCTag, 0, 4)

			badHash := in
			badHash.CreationHash = tpm2.TPM2BDigest{
				Buffer: append([]byte(nil), key.CreationHash.Buffer...),
			}
			badHash.CreationHash.Buffer[0] ^= 0x01
			_, err = badHash.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCTicket, 0, 4)

			// Scheme mismatch and an unsupported scheme are parameter 3.
			badScheme := in
			badScheme.InScheme = tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA384}),
			}
			_, err = badScheme.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCScheme, 0, 3)

			badHMAC := in
			badHMAC.InScheme = tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgHMAC,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgHMAC, &tpm2.TPMSSchemeHMAC{HashAlg: tpm2.TPMAlgSHA256}),
			}
			_, err = badHMAC.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCScheme, 0, 3)

			// A non-signing key, and a null certified object handle.
			enc := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
			badSigner := in
			badSigner.SignHandle = tpm2.AuthHandle{
				Handle: enc.ObjectHandle,
				Name:   enc.Name,
				Auth:   tpm2.PasswordAuth(nil),
			}
			_, err = badSigner.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCKey, 1, 0)

			badObject := in
			badObject.ObjectHandle = tpm2.TPMRHNull
			_, err = badObject.Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCValue, 2, 0)
		})
	}
}

func TestAttestExtraGetTime(t *testing.T) {
	now := time.Date(2040, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := func() time.Time { return now }
	const firmware = uint64(0x1122334455667788)
	s := openBasicPlatform(t,
		tpmsim.WithClock(clock),
		tpmsim.WithSeed([]byte("attest-extra-get-time")),
		tpmsim.WithMaxObjects(8),
		tpmsim.WithVendor(tpmsim.Vendor{FirmwareVersion: firmware}),
	)
	tr := s.Transport()
	now = now.Add(1500 * time.Millisecond)

	var firstKey *tpm2.CreatePrimaryResponse
	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
	}{
		{"ecc", tpm2.TPMAlgECC},
		{"rsa", tpm2.TPMAlgRSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tc.alg))
			if firstKey == nil {
				firstKey = key
			}
			read, err := (tpm2.ReadPublic{ObjectHandle: key.ObjectHandle}).Execute(tr)
			if err != nil {
				t.Fatalf("ReadPublic: %v", err)
			}
			qualifying := []byte("get-time-qualifying-data")
			rsp, err := (tpm2.GetTime{
				PrivacyAdminHandle: tpm2.TPMRHEndorsement,
				SignHandle: tpm2.AuthHandle{
					Handle: key.ObjectHandle,
					Name:   key.Name,
					Auth:   tpm2.PasswordAuth(nil),
				},
				QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
				InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			}).Execute(tr)
			if err != nil {
				t.Fatalf("GetTime: %v", err)
			}
			attest := attestExtraAttestBytes(t, rsp.TimeInfo)
			at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
			if err != nil {
				t.Fatalf("TPMS_ATTEST: %v", err)
			}
			if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestTime {
				t.Fatalf("magic/type = 0x%x/0x%x, want 0x%x/0x%x",
					at.Magic, at.Type, tpm2.TPMGeneratedValue, tpm2.TPMSTAttestTime)
			}
			if !bytes.Equal(at.QualifiedSigner.Buffer, read.QualifiedName.Buffer) {
				t.Fatalf("qualifiedSigner = %x, want %x", at.QualifiedSigner.Buffer, read.QualifiedName.Buffer)
			}
			if !bytes.Equal(at.ExtraData.Buffer, qualifying) {
				t.Fatalf("extraData = %x, want %x", at.ExtraData.Buffer, qualifying)
			}
			ti, err := at.Attested.Time()
			if err != nil {
				t.Fatalf("time attestation: %v", err)
			}
			if ti.FirmwareVersion != firmware || at.FirmwareVersion != firmware {
				t.Fatalf("firmware versions = attested 0x%x, common 0x%x, want 0x%x",
					ti.FirmwareVersion, at.FirmwareVersion, firmware)
			}
			rc, err := (tpm2.ReadClock{}).Execute(tr)
			if err != nil {
				t.Fatalf("ReadClock: %v", err)
			}
			if ti.Time.Time != rc.CurrentTime.Time || ti.Time.ClockInfo != rc.CurrentTime.ClockInfo {
				t.Fatalf("attested time %+v, want %+v", ti.Time, rc.CurrentTime)
			}
			sum := sha256.Sum256(attest)
			if err := verifySignature(s.EKCA(), nil, key, tc.alg, sum[:], rsp.Signature); err != nil {
				t.Fatalf("GetTime signature: %v", err)
			}
		})
	}

	// NULL signer with an unsupported-for-signing scheme still emits a null
	// signature and names TPM_RH_NULL.
	nullRsp, err := (tpm2.GetTime{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle:         tpm2.TPMRHNull,
		QualifyingData:     tpm2.TPM2BData{Buffer: []byte("null-time")},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgHMAC,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgHMAC, &tpm2.TPMSSchemeHMAC{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetTime(NULL): %v", err)
	}
	if nullRsp.Signature.SigAlg != tpm2.TPMAlgNull {
		t.Fatalf("NULL signer sigAlg = 0x%x, want TPM_ALG_NULL", nullRsp.Signature.SigAlg)
	}
	nullAt, err := nullRsp.TimeInfo.Contents()
	if err != nil {
		t.Fatalf("NULL signer TPMS_ATTEST: %v", err)
	}
	if !bytes.Equal(nullAt.QualifiedSigner.Buffer, attestExtraHandleName(tpm2.TPMRHNull)) {
		t.Fatalf("NULL signer qualifiedSigner = %x, want %x",
			nullAt.QualifiedSigner.Buffer, attestExtraHandleName(tpm2.TPMRHNull))
	}
	if !bytes.Equal(nullAt.ExtraData.Buffer, []byte("null-time")) {
		t.Fatalf("NULL signer extraData = %q", nullAt.ExtraData.Buffer)
	}
	nullTI, err := nullAt.Attested.Time()
	if err != nil {
		t.Fatalf("NULL signer time attestation: %v", err)
	}
	if nullTI.FirmwareVersion != firmware {
		t.Fatalf("NULL signer firmware = 0x%x, want 0x%x", nullTI.FirmwareVersion, firmware)
	}

	// Only the endorsement hierarchy is a valid privacy administrator.
	_, err = (tpm2.GetTime{
		PrivacyAdminHandle: tpm2.TPMRHOwner,
		SignHandle: tpm2.AuthHandle{
			Handle: firstKey.ObjectHandle,
			Name:   firstKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCValue, 1, 0)

	// A non-signing key is a handle 2 key error.
	enc := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	_, err = (tpm2.GetTime{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: enc.ObjectHandle,
			Name:   enc.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCKey, 2, 0)

	// Scheme mismatch and unsupported schemes are parameter 2.
	_, err = (tpm2.GetTime{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: firstKey.ObjectHandle,
			Name:   firstKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA384}),
		},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCScheme, 0, 2)

	_, err = (tpm2.GetTime{
		PrivacyAdminHandle: tpm2.TPMRHEndorsement,
		SignHandle: tpm2.AuthHandle{
			Handle: firstKey.ObjectHandle,
			Name:   firstKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgHMAC,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgHMAC, &tpm2.TPMSSchemeHMAC{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}).Execute(tr)
	attestExtraExpectError(t, err, tpm2.TPMRCScheme, 0, 2)
}

func TestAttestExtraMakeCredential(t *testing.T) {
	secret := []byte("a 32-byte credential value here")
	for _, tc := range []struct {
		name string
		tmpl tpm2.TPMTPublic
	}{
		{"rsa", tpm2.RSAEKTemplate},
		{"ecc", tpm2.ECCEKTemplate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openBasicPlatform(t,
				tpmsim.WithSeed([]byte("attest-extra-make-credential-"+tc.name)),
				tpmsim.WithMaxObjects(8),
			)
			tr := s.Transport()
			ek := createPrimary(t, tr, tpm2.TPMRHEndorsement, tc.tmpl)
			ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
			akNamed := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
			rsp, err := (tpm2.MakeCredential{
				Handle:     ek.ObjectHandle,
				Credential: tpm2.TPM2BDigest{Buffer: secret},
				ObjectName: ak.Name,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("MakeCredential: %v", err)
			}
			if len(rsp.CredentialBlob.Buffer) == 0 || len(rsp.Secret.Buffer) == 0 {
				t.Fatal("MakeCredential returned an empty blob or secret")
			}
			// ActivateCredential is an independent implementation path that
			// validates the credential integrity and recovers the secret.
			if got := activate(t, tr, akNamed, ek, rsp.CredentialBlob.Buffer, rsp.Secret.Buffer); !bytes.Equal(got, secret) {
				t.Fatalf("activated %q, want %q", got, secret)
			}
			bad := append([]byte(nil), rsp.CredentialBlob.Buffer...)
			bad[len(bad)-1] ^= 0x01
			if _, err := activateErr(tr, akNamed, ek, bad, rsp.Secret.Buffer); err == nil {
				t.Fatal("a corrupted credential blob was accepted")
			}

			// The objectName binds the credential to the named AK.
			otherAK := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgRSA))
			otherRsp, err := (tpm2.MakeCredential{
				Handle:     ek.ObjectHandle,
				Credential: tpm2.TPM2BDigest{Buffer: secret},
				ObjectName: otherAK.Name,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("MakeCredential(other AK): %v", err)
			}
			if _, err := activateErr(tr, akNamed, ek, otherRsp.CredentialBlob.Buffer, otherRsp.Secret.Buffer); err == nil {
				t.Fatal("a credential for another AK name was accepted")
			}

			_, err = (tpm2.MakeCredential{
				Handle:     ek.ObjectHandle,
				Credential: tpm2.TPM2BDigest{Buffer: make([]byte, 33)},
				ObjectName: ak.Name,
			}).Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCSize, 0, 1)

			_, err = (tpm2.MakeCredential{
				Handle:     ak.ObjectHandle,
				Credential: tpm2.TPM2BDigest{Buffer: secret},
				ObjectName: ak.Name,
			}).Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCType, 1, 0)

			_, err = (tpm2.MakeCredential{
				Handle:     tpm2.TPMRHNull,
				Credential: tpm2.TPM2BDigest{Buffer: secret},
				ObjectName: ak.Name,
			}).Execute(tr)
			attestExtraExpectError(t, err, tpm2.TPMRCValue, 1, 0)
		})
	}

	// A restricted decryption template outside the low-range EK profile is
	// refused explicitly rather than reaching the credential helper.
	t.Run("unsupported-template", func(t *testing.T) {
		s := openBasicPlatform(t,
			tpmsim.WithSeed([]byte("attest-extra-make-credential-unsupported")),
			tpmsim.WithMaxObjects(8),
		)
		tr := s.Transport()
		tmpl := tpm2.ECCEKTemplate
		params, err := tmpl.Parameters.ECCDetail()
		if err != nil {
			t.Fatalf("ECCEKTemplate parameters: %v", err)
		}
		copyParams := *params
		params = &copyParams
		params.CurveID = tpm2.TPMECCNistP384
		tmpl.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, params)
		key := createPrimary(t, tr, tpm2.TPMRHEndorsement, tmpl)
		ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
		_, err = (tpm2.MakeCredential{
			Handle:     key.ObjectHandle,
			Credential: tpm2.TPM2BDigest{Buffer: secret},
			ObjectName: ak.Name,
		}).Execute(tr)
		attestExtraExpectError(t, err, tpm2.TPMRCType, 1, 0)
	})
}
