// Package ekcert encodes the X.509 profile used for simulated endorsement keys.
package ekcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"
)

// OIDs of the TCG EK Credential Profile attributes.
var (
	oidTpmManufacturer = asn1.ObjectIdentifier{2, 23, 133, 2, 1}
	oidTpmModel        = asn1.ObjectIdentifier{2, 23, 133, 2, 2}
	oidTpmVersion      = asn1.ObjectIdentifier{2, 23, 133, 2, 3}
	oidEKCertificate   = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

	oidSAN         = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidBasicConstr = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidEKU         = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidAIA         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidCRLDP       = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidAdCAIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
)

// URLs returns the local issuer and CRL identifiers embedded in the EK leaf.
// No network lookup is performed.
func URLs(issuer *x509.Certificate) (certificate, crl string) {
	sum := sha256.Sum256(issuer.Raw)
	n := hex.EncodeToString(sum[:8])
	return "http://tpmsim.invalid/ca/" + n + ".cer", "http://tpmsim.invalid/crl/" + n + ".crl"
}

// derTag builds one DER TLV with an explicit class and tag. Constructed
// encodings (SEQUENCE, SET and the explicit context tags) set bit 5.
func derTag(class, tag int, content []byte) []byte {
	out := []byte{byte(class<<6 | 0x20 | tag)}
	out = append(out, derLen(len(content))...)
	return append(out, content...)
}

func derPrim(class, tag int, content []byte) []byte {
	out := []byte{byte(class<<6 | tag)}
	out = append(out, derLen(len(content))...)
	return append(out, content...)
}

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n & 0xff)}, b...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic("tpmsim: marshalling OID: " + err.Error())
	}
	return b
}

// rdnDER builds one RelativeDistinguishedName.
func rdnDER(oid asn1.ObjectIdentifier, value string) []byte {
	atv := derTag(0, 16, append(derOID(oid), derPrim(0, 12, []byte(value))...))
	return derTag(0, 17, atv)
}

// generalNamesDER builds a GeneralNames holding one directoryName.
func generalNamesDER(rdns [][]byte) []byte {
	name := derTag(0, 16, bytes.Join(rdns, nil))
	dir := derTag(2, 4, name)
	return derTag(0, 16, dir)
}

// uriGeneralNameDER builds a GeneralName of type uniformResourceIdentifier.
func uriGeneralNameDER(uri string) []byte { return derPrim(2, 6, []byte(uri)) }

// aiaDER builds an AuthorityInfoAccessSyntax with one caIssuers entry.
func aiaDER(uri string) []byte {
	desc := derTag(0, 16, append(derOID(oidAdCAIssuers), uriGeneralNameDER(uri)...))
	return derTag(0, 16, desc)
}

// crlDPDER builds a CRLDistributionPoints holding one fullName URI.
func crlDPDER(uri string) []byte {
	fullName := derTag(2, 0, uriGeneralNameDER(uri))
	dpName := derTag(2, 0, fullName)
	dp := derTag(0, 16, dpName)
	return derTag(0, 16, dp)
}

// Leaf contains the inputs to a single EK certificate issuance.
type Leaf struct {
	Public              crypto.PublicKey
	Manufacturer        string
	Model               string
	FirmwareVersion     uint64
	Serial              *big.Int
	NotBefore, NotAfter time.Time

	// EK Credential Profile §3.2.11.2 requires the list on every leaf when a PQC EK is issued.
	Algorithms []asn1.ObjectIdentifier
}

// subjectKeyID returns the SHA-1 key identifier of a public key.
func subjectKeyID(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(der)
	return sum[:]
}

// signatureAlgorithm picks the certificate signature algorithm for a key.
func signatureAlgorithm(key crypto.Signer) x509.SignatureAlgorithm {
	switch key.(type) {
	case *ecdsa.PrivateKey:
		return x509.ECDSAWithSHA256
	case *rsa.PrivateKey:
		return x509.SHA256WithRSA
	}
	return x509.UnknownSignatureAlgorithm
}

// Root builds a self-signed EK CA root certificate.
func Root(key crypto.Signer, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	ski := subjectKeyID(key.Public())
	serial := new(big.Int).SetBytes(ski)
	serial.SetBit(serial, 127, 0)
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tpmsim EK CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: creating EK CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: parsing EK CA certificate: %w", err)
	}
	return cert, nil
}

// Issue returns the DER of the EK certificate.
func Issue(issuer *x509.Certificate, signer crypto.Signer, p Leaf) ([]byte, error) {
	manufacturer := manufacturerID(p.Manufacturer)
	version := fmt.Sprintf("id:%08X", uint32(p.FirmwareVersion>>32))
	san := generalNamesDER([][]byte{
		rdnDER(oidTpmManufacturer, manufacturer),
		rdnDER(oidTpmModel, p.Model),
		rdnDER(oidTpmVersion, version),
	})
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{oidEKCertificate})
	if err != nil {
		return nil, err
	}
	var usageBits byte
	if _, ok := p.Public.(*ecdsa.PublicKey); ok {
		usageBits = 0x08 // keyAgreement (X.509 bit 4)
	} else {
		usageBits = 0x20 // keyEncipherment (X.509 bit 2)
	}
	keyUsage := derPrim(0, 3, []byte{0x00, usageBits})
	basicConstraints := derTag(0, 16, nil)

	exts := []pkix.Extension{
		{Id: oidSAN, Critical: true, Value: san},
		{Id: oidKeyUsage, Critical: true, Value: keyUsage},
		{Id: oidBasicConstr, Critical: true, Value: basicConstraints},
		{Id: oidEKU, Critical: false, Value: eku},
	}
	if len(p.Algorithms) > 0 {
		ext, err := algorithmList(p.Algorithms)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	caURL, crlURL := URLs(issuer)
	exts = append(exts,
		pkix.Extension{Id: oidAIA, Value: aiaDER(caURL)},
		pkix.Extension{Id: oidCRLDP, Value: crlDPDER(crlURL)},
	)
	aki := issuer.SubjectKeyId
	if len(aki) == 0 {
		aki = subjectKeyID(issuer.PublicKey)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       p.Serial,
		Subject:            pkix.Name{},
		NotBefore:          p.NotBefore,
		NotAfter:           p.NotAfter,
		ExtraExtensions:    exts,
		AuthorityKeyId:     aki,
		SignatureAlgorithm: signatureAlgorithm(signer),
	}
	if k, ok := p.Public.(*mlkem.EncapsulationKey768); ok {
		return issueKEM(issuer, signer, tmpl, k)
	}
	der, err := x509.CreateCertificate(nil, tmpl, issuer, p.Public, signer)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: creating EK certificate: %w", err)
	}
	return der, nil
}

// CRL returns the DER of an empty CRL signed by signer.
func CRL(issuer *x509.Certificate, signer crypto.Signer, thisUpdate, nextUpdate time.Time, number int) ([]byte, error) {
	aki := issuer.SubjectKeyId
	if len(aki) == 0 {
		aki = subjectKeyID(issuer.PublicKey)
	}
	tmpl := &x509.RevocationList{
		SignatureAlgorithm: signatureAlgorithm(signer),
		Number:             big.NewInt(int64(number)),
		ThisUpdate:         thisUpdate,
		NextUpdate:         nextUpdate,
		AuthorityKeyId:     aki,
	}
	der, err := x509.CreateRevocationList(nil, tmpl, issuer, signer)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: creating CRL: %w", err)
	}
	return der, nil
}

// manufacturerID renders TPM_PT_MANUFACTURER as the SAN's "id:XXXXXXXX" form.
func manufacturerID(s string) string {
	b := []byte(s)
	for len(b) < 4 {
		b = append(b, 0)
	}
	return fmt.Sprintf("id:%02X%02X%02X%02X", b[0], b[1], b[2], b[3])
}
