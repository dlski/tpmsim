// Response codes of refused TPM2_ActivateCredential inputs, observed against
// the Microsoft reference simulator (go-tpm-tools v0.4.11). The 32-bit value
// includes the FMT1 parameter index bits because the reference encodes the
// offending parameter there.
package conformance_test

import (
	"errors"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// TestActivateCredentialFailureCodes asserts the full raw TPM_RC for every
// refused ActivateCredential input on both low-range EKs.
func TestActivateCredentialFailureCodes(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("p01-enrollment-failures")))
	tr := s.Transport()
	secret := []byte("a 32-byte credential value here")

	ekRSA := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
	ekECC := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.ECCEKTemplate)
	rsaPub, err := ekRSA.OutPublic.Contents()
	if err != nil {
		t.Fatalf("RSA EK public: %v", err)
	}
	eccPub, err := ekECC.OutPublic.Contents()
	if err != nil {
		t.Fatalf("ECC EK public: %v", err)
	}
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	akName := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	// A deterministic random source fixes the RSA ciphertext, so the
	// cross-EK input below has a stable TPM_RC.
	idRSA, encRSA, err := tpmsim.MakeCredential(rsaPub, ak.Name, secret, newFixedRand())
	if err != nil {
		t.Fatalf("MakeCredential(RSA): %v", err)
	}
	idECC, encECC, err := tpmsim.MakeCredential(eccPub, ak.Name, secret, newFixedRand())
	if err != nil {
		t.Fatalf("MakeCredential(ECC): %v", err)
	}
	flipLast := func(b []byte) []byte {
		c := append([]byte(nil), b...)
		c[len(c)-1] ^= 0x01
		return c
	}

	check := func(t *testing.T, name string, ek *tpm2.CreatePrimaryResponse, id, enc []byte, want tpm2.TPMRC) {
		t.Helper()
		_, err := activateErr(tr, akName, ek, id, enc)
		if err == nil {
			t.Errorf("%s: accepted the credential, want raw TPM_RC 0x%x", name, uint32(want))
			return
		}
		var rc tpm2.TPMRC
		if !errors.As(err, &rc) {
			t.Errorf("%s: %v is not a TPM_RC, want raw 0x%x", name, err, uint32(want))
			return
		}
		if rc != want {
			t.Errorf("%s: raw TPM_RC 0x%x (%v), want 0x%x (%v)", name, uint32(rc), err, uint32(want), want.Error())
		}
	}

	check(t, "rsa/corrupt-id-object", ekRSA, flipLast(idRSA), encRSA, 0x1df)
	check(t, "rsa/corrupt-encrypted", ekRSA, idRSA, flipLast(encRSA), 0x2c4)
	check(t, "ecc/corrupt-id-object", ekECC, flipLast(idECC), encECC, 0x1df)
	check(t, "ecc/corrupt-encrypted", ekECC, idECC, flipLast(encECC), 0x2e7)
	check(t, "ecc-blob-on-rsa-ek", ekRSA, idECC, encECC, 0x2d5)
	check(t, "rsa-blob-on-ecc-ek", ekECC, idRSA, encRSA, 0x2d5)
	check(t, "rsa/short-secret", ekRSA, idRSA, encRSA[:1], 0x2d5)
	check(t, "ecc/short-secret", ekECC, idECC, encECC[:1], 0x2da)
	check(t, "rsa/empty-id-object", ekRSA, nil, encRSA, 0x1da)
	check(t, "rsa/empty-secret", ekRSA, idRSA, nil, 0x2d5)

	// A credential made for a different AK name: free the ECC EK slot first.
	if _, err := (tpm2.FlushContext{FlushHandle: ekECC.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(ECC EK): %v", err)
	}
	otherAK := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgRSA))
	idOther, encOther, err := tpmsim.MakeCredential(rsaPub, otherAK.Name, secret, newFixedRand())
	if err != nil {
		t.Fatalf("MakeCredential(other AK): %v", err)
	}
	check(t, "rsa/wrong-ak-name", ekRSA, idOther, encOther, 0x1df)

	// A restricted signing key in the keyHandle slot is not a decryption key.
	// The reference answers TPM_RC_TYPE against handle 2 (0x28a) before it
	// decrypts the secret, with no parameter index for the blob or secret.
	_, err = (tpm2.ActivateCredential{
		ActivateHandle: akName,
		KeyHandle:      tpm2.AuthHandle{Handle: otherAK.ObjectHandle, Name: otherAK.Name, Auth: tpm2.PasswordAuth(nil)},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idOther},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encOther},
	}).Execute(tr)
	if err == nil {
		t.Fatal("rsa/signing-keyhandle: accepted a signing key as keyHandle")
	}
	var keyRC tpm2.TPMRC
	if !errors.As(err, &keyRC) {
		t.Fatalf("rsa/signing-keyhandle: %v is not a TPM_RC, want raw 0x28a", err)
	}
	if keyRC != 0x28a {
		t.Fatalf("rsa/signing-keyhandle: raw TPM_RC 0x%x (%v), want 0x28a (%v)", uint32(keyRC), err, tpm2.TPMRCType)
	}
}
