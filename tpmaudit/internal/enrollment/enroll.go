// Package enrollment shares credential activation operations between the audit examples.
package enrollment

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// CreatePrimary creates an endorsement-hierarchy primary from the supplied template.
func CreatePrimary(tr transport.TPM, tmpl tpm2.TPMTPublic) (*tpm2.CreatePrimaryResponse, error) {
	return (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tmpl),
	}).Execute(tr)
}

// AKTemplate returns a restricted ECC signing key for TPM attestations.
func AKTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          true,
			SignEncrypt:         true,
		},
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

// Activate issues a credential challenge for the AK Name and checks recovery.
func Activate(tr transport.TPM, ek, ak *tpm2.CreatePrimaryResponse, secret []byte) error {
	ekPub, err := ek.OutPublic.Contents()
	if err != nil {
		return fmt.Errorf("parse EK public area: %w", err)
	}
	idObject, encSecret, err := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
	if err != nil {
		return fmt.Errorf("MakeCredential: %w", err)
	}
	sess := tpm2.Policy(tpm2.TPMAlgSHA256, 32, func(t transport.TPM, handle tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
		_, err := (tpm2.PolicySecret{
			AuthHandle:    tpm2.TPMRHEndorsement,
			PolicySession: handle,
			NonceTPM:      nonce,
		}).Execute(t)
		return err
	})
	rsp, err := (tpm2.ActivateCredential{
		ActivateHandle: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		KeyHandle: tpm2.AuthHandle{
			Handle: ek.ObjectHandle,
			Name:   ek.Name,
			Auth:   sess,
		},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idObject},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encSecret},
	}).Execute(tr)
	if err != nil {
		return fmt.Errorf("ActivateCredential: %w", err)
	}
	if !bytes.Equal(rsp.CertInfo.Buffer, secret) {
		return errors.New("recovered credential does not match")
	}
	return nil
}
