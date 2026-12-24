package ekcert

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// EK Credential Profile 2.7 §3.2.11.2. Advertise the strongest issued
// parameter set in each family on every leaf from this issuer.
func algorithmList(algorithms []asn1.ObjectIdentifier) (pkix.Extension, error) {
	type attribute struct {
		ID     asn1.ObjectIdentifier
		Values [][]asn1.ObjectIdentifier `asn1:"set"`
	}
	der, err := asn1.Marshal([]attribute{{ID: asn1.ObjectIdentifier{2, 23, 133, 2, 26}, Values: [][]asn1.ObjectIdentifier{algorithms}}})
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 9}, Value: der}, err
}

var OIDMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}

type kemSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	Key       asn1.BitString
}

func publicInfo(k *mlkem.EncapsulationKey768) kemSPKI {
	return kemSPKI{pkix.AlgorithmIdentifier{Algorithm: OIDMLKEM768}, asn1.BitString{Bytes: k.Bytes(), BitLength: 8 * mlkem.EncapsulationKeySize768}}
}

// issueKEM provides the ML-KEM SubjectPublicKeyInfo missing from Go 1.27
// crypto/x509. RFC 9935 requires absent algorithm parameters and raw key bytes.
func issueKEM(issuer *x509.Certificate, signer crypto.Signer, tmpl *x509.Certificate, key *mlkem.EncapsulationKey768) ([]byte, error) {
	alg := pkix.AlgorithmIdentifier{}
	switch tmpl.SignatureAlgorithm {
	case x509.ECDSAWithSHA256:
		alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	case x509.SHA256WithRSA:
		alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
		alg.Parameters = asn1.NullRawValue
	default:
		return nil, errors.New("tpmsim: ML-KEM EK requires an ECDSA or RSA issuer")
	}
	type validity struct{ Start, End time.Time }
	type leaf struct {
		Version    int `asn1:"explicit,tag:0"`
		Serial     *big.Int
		Signature  pkix.AlgorithmIdentifier
		Issuer     asn1.RawValue
		Validity   validity
		Subject    pkix.RDNSequence
		Public     kemSPKI
		Extensions []pkix.Extension `asn1:"explicit,tag:3"`
	}
	exts := tmpl.ExtraExtensions
	if id := tmpl.AuthorityKeyId; len(id) != 0 {
		aki, err := asn1.Marshal(struct {
			ID []byte `asn1:"tag:0"`
		}{id})
		if err != nil {
			return nil, err
		}
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: aki})
	}
	tbs, err := asn1.Marshal(leaf{
		Version: 2, Serial: tmpl.SerialNumber, Signature: alg,
		Issuer: asn1.RawValue{FullBytes: issuer.RawSubject}, Validity: validity{tmpl.NotBefore.UTC(), tmpl.NotAfter.UTC()},
		Public: publicInfo(key), Extensions: exts,
	})
	if err != nil {
		return nil, err
	}
	sig, err := crypto.SignMessage(signer, rand.Reader, tbs, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if err = issuer.CheckSignature(tmpl.SignatureAlgorithm, tbs, sig); err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Body      asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

// MatchesKEM compares the entire encoded algorithm identifier and public key.
func MatchesKEM(cert *x509.Certificate, k *mlkem.EncapsulationKey768) bool {
	der, err := asn1.Marshal(publicInfo(k))
	return err == nil && bytes.Equal(cert.RawSubjectPublicKeyInfo, der)
}
