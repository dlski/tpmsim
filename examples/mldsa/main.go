// Run from the repository root with go -C tpmsim run ../examples/mldsa/main.go.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func main() {
	d, err := tpmsim.NewBuilder().WithMLKEM().WithMLDSA().Open()
	if err != nil {
		log.Fatal(err)
	}
	defer d.Close()
	// This local example owns the test issuer. A verifier needs its own trust anchor.
	cert, err := x509.ParseCertificate(d.EKCertificate(tpmsim.EKMLKEM768))
	if err != nil {
		log.Fatal(err)
	}
	if err = cert.CheckSignatureFrom(d.EKCA().Cert); err != nil {
		log.Fatal(err)
	}
	if err = enroll(d.Transport(), cert); err != nil {
		log.Fatal(err)
	}
	fmt.Println("ML-DSA-65    H-27 activation and fresh PCR 7 quote verified")
}

func enroll(tr transport.TPM, cert *x509.Certificate) error {
	ek, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: mlkem768.EKTemplate().TPM2B()}).Execute(tr)
	if err != nil {
		return err
	}
	recipient, err := mlkem768.Parse(ek.OutPublic)
	if err != nil {
		return err
	}
	if !recipient.MatchesCertificate(cert) {
		return errors.New("H-27 key mismatch")
	}
	labeled, err := recipient.LabeledKey()
	if err != nil {
		return err
	}

	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		return err
	}
	pub, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		return err
	}
	expected := mldsa65.Template()
	expected.Unique = pub.Unique
	area := expected.TPM2B()
	name := name384(area.Bytes())
	if !bytes.Equal(ak.OutPublic.Bytes(), area.Bytes()) || !bytes.Equal(ak.Name.Buffer, name) {
		return errors.New("unexpected attestation key")
	}
	handle := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}

	secret := make([]byte, 32)
	rand.Read(secret)
	blob, enc, err := tpm2.CreateCredential(rand.Reader, labeled, name, secret)
	if err != nil {
		return err
	}
	policy := tpm2.Policy(tpm2.TPMAlgSHA384, 32, mlkem768.EKPolicy(tpm2.PasswordAuth(nil)))
	result, err := (tpm2.ActivateCredential{
		ActivateHandle: handle, KeyHandle: tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: policy},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: blob}, Secret: tpm2.TPM2BEncryptedSecret{Buffer: enc},
	}).Execute(tr)
	if err != nil {
		return err
	}
	if !bytes.Equal(result.CertInfo.Buffer, secret) {
		return errors.New("credential mismatch")
	}
	owner := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner))
	return checkQuote(tr, handle, pub, name384(append(owner, name...)))
}

func name384(data []byte) []byte {
	digest := sha512.Sum384(data)
	return append(binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA384)), digest[:]...)
}

func checkQuote(tr transport.TPM, key tpm2.NamedHandle, pub mldsa65.Public, qualified []byte) error {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x80, 0, 0}},
	}}
	statement, sig, err := mldsa65.Quote(tr, key, nil, nonce, selection)
	if err != nil {
		return err
	}
	if err = pub.Verify(statement, sig); err != nil {
		return err
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](statement)
	if err != nil {
		return err
	}
	if !bytes.Equal(tpm2.Marshal(*a), statement) || !bytes.Equal(a.ExtraData.Buffer, nonce) || !bytes.Equal(a.QualifiedSigner.Buffer, qualified) {
		return errors.New("unexpected signer or challenge")
	}
	q, err := a.Attested.Quote()
	if err != nil {
		return err
	}
	// A fresh device has an all-zero SHA-256 PCR 7. The AK uses SHA-384 for the selection digest.
	want := sha512.Sum384(make([]byte, 32))
	if !bytes.Equal(tpm2.Marshal(q.PCRSelect), tpm2.Marshal(selection)) || !bytes.Equal(q.PCRDigest.Buffer, want[:]) {
		return errors.New("unexpected PCR evidence")
	}
	return nil
}
