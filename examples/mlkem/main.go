// Run from the repository root with go -C tpmsim run ../examples/mlkem/main.go.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"log"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func main() {
	device, err := tpmsim.NewBuilder().WithMLKEM().Open()
	if err != nil {
		log.Fatal(err)
	}
	defer device.Close()
	tr := device.Transport()
	if err := exchange(tr); err != nil {
		log.Fatal(err)
	}
	fmt.Println("ML-KEM-768   protected round trip verified")
	// The example owns the simulator and supplies its test issuer to the verifier.
	if err := enroll(tr, device.EKCA().Cert); err != nil {
		log.Fatal(err)
	}
	fmt.Println("H-27         NV certificate verified and ECC attestation key activated")
}

func exchange(tr transport.TPM) error {
	key, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mlkem768.Template().TPM2B()}).Execute(tr)
	if err != nil {
		return err
	}
	handle := tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}
	defer (tpm2.FlushContext{FlushHandle: handle.Handle}).Execute(tr)
	// go-tpm v0.9.8 accepts RSA or ECC for its Salted session option.
	salt, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
	if err != nil {
		return err
	}
	defer (tpm2.FlushContext{FlushHandle: salt.ObjectHandle}).Execute(tr)
	saltPublic, err := salt.OutPublic.Contents()
	if err != nil {
		return err
	}
	protect := func() tpm2.Session {
		return tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(salt.ObjectHandle, *saltPublic), tpm2.AESEncryption(128, tpm2.EncryptOut))
	}
	shared, ct, err := mlkem768.Encapsulate(tr, handle, protect())
	if err != nil {
		return err
	}
	result, err := mlkem768.Decapsulate(tr, handle, protect(), ct)
	if err != nil {
		return err
	}
	if !bytes.Equal(shared, result) {
		return errors.New("shared keys differ")
	}
	return nil
}

func readCertificate(tr transport.TPM) (*x509.Certificate, error) {
	const index = tpm2.TPMHandle(0x01c00062)
	info, err := (tpm2.NVReadPublic{NVIndex: index}).Execute(tr)
	if err != nil {
		return nil, err
	}
	public, err := info.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	handle := tpm2.NamedHandle{Handle: index, Name: info.NVName}
	var der []byte
	for offset := uint16(0); offset < public.DataSize; {
		size := min(uint16(512), public.DataSize-offset)
		part, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: handle, Offset: offset, Size: size}).Execute(tr)
		if err != nil {
			return nil, err
		}
		if len(part.Data.Buffer) != int(size) {
			return nil, errors.New("short certificate read")
		}
		der = append(der, part.Data.Buffer...)
		offset += size
	}
	return x509.ParseCertificate(der)
}

func enroll(tr transport.TPM, issuer *x509.Certificate) error {
	cert, err := readCertificate(tr)
	if err != nil {
		return err
	}
	if err = cert.CheckSignatureFrom(issuer); err != nil {
		return err
	}
	ek, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: mlkem768.EKTemplate().TPM2B()}).Execute(tr)
	if err != nil {
		return err
	}
	pub, err := mlkem768.Parse(ek.OutPublic)
	if err != nil {
		return err
	}
	if !pub.MatchesCertificate(cert) {
		return errors.New("certificate does not identify this primary")
	}
	recipient, err := pub.LabeledKey()
	if err != nil {
		return err
	}

	akTemplate := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, Restricted: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
	}
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(akTemplate)}).Execute(tr)
	if err != nil {
		return err
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	blob, enc, err := tpm2.CreateCredential(rand.Reader, recipient, ak.Name.Buffer, challenge)
	if err != nil {
		return err
	}
	ekAuth := tpm2.Policy(tpm2.TPMAlgSHA384, 32, mlkem768.EKPolicy(tpm2.PasswordAuth(nil)))
	result, err := (tpm2.ActivateCredential{
		ActivateHandle: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		KeyHandle:      tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: ekAuth},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: blob}, Secret: tpm2.TPM2BEncryptedSecret{Buffer: enc},
	}).Execute(tr)
	if err != nil {
		return err
	}
	if !bytes.Equal(result.CertInfo.Buffer, challenge) {
		return errors.New("credential mismatch")
	}
	return nil
}
