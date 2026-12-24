package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
	"github.com/google/go-tpm/tpm2"
)

// ekTemplate returns the low-range EK Credential Profile template for alg.
func ekTemplate(alg EKAlg) tpm2.TPMTPublic {
	if alg == EKECCP256 {
		return tpm2.ECCEKTemplate
	}
	return tpm2.RSAEKTemplate
}

// newSerial draws the 16-byte certificate serial, with the top bit cleared.
func (s *TPM) newSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(s.cfg.rand, b); err != nil {
		return nil, fmt.Errorf("tpmsim: drawing serial: %w", err)
	}
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b), nil
}

func keyKind(tmpl *tpm2.TPMTPublic) (string, error) {
	switch tmpl.Type {
	case tpm2.TPMAlgRSA:
		p, err := tmpl.Parameters.RSADetail()
		if err != nil {
			return "", err
		}
		switch int(p.KeyBits) {
		case 2048:
			return "RSA-2048", nil
		case 3072:
			return "RSA-3072", nil
		case 4096:
			return "RSA-4096", nil
		}
		return "", fmt.Errorf("unsupported RSA key size %d", p.KeyBits)
	case tpm2.TPMAlgECC:
		p, err := tmpl.Parameters.ECCDetail()
		if err != nil {
			return "", err
		}
		switch p.CurveID {
		case tpm2.TPMECCNistP256:
			return "P-256", nil
		case tpm2.TPMECCNistP384:
			return "P-384", nil
		case tpm2.TPMECCNistP521:
			return "P-521", nil
		}
		return "", fmt.Errorf("unsupported ECC curve %d", p.CurveID)
	}
	return "", fmt.Errorf("unsupported key type %d", tmpl.Type)
}

func fillUnique(tmpl *tpm2.TPMTPublic, priv crypto.Signer) error {
	switch pub := priv.Public().(type) {
	case *rsa.PublicKey:
		tmpl.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{
			Buffer: pub.N.Bytes(),
		})
	case *ecdsa.PublicKey:
		raw, err := pub.Bytes()
		if err != nil {
			return fmt.Errorf("tpmsim: unusable ECC public key: %w", err)
		}
		// Bytes returns the SEC 1 uncompressed point, 0x04 ‖ X ‖ Y.
		if len(raw) > 0 && raw[0] == 4 && len(raw)%2 == 1 {
			raw = raw[1:]
		}
		if len(raw)%2 != 0 {
			return fmt.Errorf("tpmsim: unusable ECC public key")
		}
		half := len(raw) / 2
		tmpl.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[:half]...)},
			Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[half:]...)},
		})
	default:
		return fmt.Errorf("unsupported public key %T", priv.Public())
	}
	return nil
}

// objectName computes nameAlg ‖ H_nameAlg(TPMT_PUBLIC).
func objectName(tmpl *tpm2.TPMTPublic) ([]byte, error) {
	n, err := tpm2.ObjectName(tmpl)
	if err != nil {
		return nil, err
	}
	return n.Buffer, nil
}

func curveByName(kind string) elliptic.Curve {
	switch kind {
	case "P-384":
		return elliptic.P384()
	case "P-521":
		return elliptic.P521()
	}
	return elliptic.P256()
}

// primaryLabel is the DeriveKey label for a primary key of tmpl.
func primaryLabel(tmpl *tpm2.TPMTPublic, sensitiveData []byte) string {
	h := sha256.New()
	h.Write(tpm2.Marshal(*tmpl))
	h.Write(sensitiveData)
	return "tpmsim/primary/" + hex.EncodeToString(h.Sum(nil))
}

// makeEK manufactures the endorsement key for alg and writes its certificate
// to the standard NV index.
func (s *TPM) makeEK(alg EKAlg, notBefore, notAfter time.Time) error {
	if alg == EKMLKEM768 {
		return s.makeKEMEndorsement(notBefore, notAfter)
	}
	tmpl := ekTemplate(alg)
	label := primaryLabel(&tmpl, nil)
	priv, err := s.newKeyFromTemplateSeed(&tmpl, label, s.device.seeds.Endorsement)
	if err != nil {
		return fmt.Errorf("tpmsim: generating EK %s: %w", alg, err)
	}
	if err := fillUnique(&tmpl, priv); err != nil {
		return err
	}
	area := tpm2.Marshal(tmpl)
	name, err := objectName(&tmpl)
	if err != nil {
		return err
	}
	serial, err := s.newSerial()
	if err != nil {
		return err
	}
	cert, err := s.issueEKCertificate(priv.Public(), serial, notBefore, notAfter)
	if err != nil {
		return fmt.Errorf("tpmsim: issuing EK certificate: %w", err)
	}
	s.device.eks[alg] = &ekInfo{
		Alg: alg, Index: alg.nvIndex(), Public: priv.Public(),
		Area: area, Name: name, Cert: cert, Priv: priv,
	}
	s.device.nv.defineEKCertNV(alg, cert)
	return nil
}

// ekCertNVAttrs is the TPMA_NV mask of a pre-provisioned EK certificate index:
// PPWRITE | WRITEDEFINE | PPREAD | OWNERREAD | AUTHREAD | NO_DA | WRITTEN |
// PLATFORMCREATE.
func ekCertNVAttrs() tpm2.TPMANV {
	return tpm2.TPMANV{
		PPWrite:        true,
		WriteDefine:    true,
		PPRead:         true,
		OwnerRead:      true,
		AuthRead:       true,
		NoDA:           true,
		Written:        true,
		PlatformCreate: true,
	}
}

// defineEKCertNV writes the EK certificate into its standard NV index.
func (st *nvStore) defineEKCertNV(alg EKAlg, cert []byte) {
	idx := alg.nvIndex()
	pub := &tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: ekCertNVAttrs(),
		DataSize:   uint16(len(cert)),
	}
	st.define(&nvArea{
		origin:  nvProvisionedEK,
		Index:   idx,
		Public:  pub,
		Data:    append([]byte(nil), cert...),
		Written: true,
	})
}

// wrongEKCertCached returns the substitute certificate for alg, generating it
// once per TPM so that chunks of a read stay consistent.
func (s *TPM) wrongEKCertCached(alg EKAlg) []byte {
	if s.derived.wrongEK == nil {
		s.derived.wrongEK = map[EKAlg][]byte{}
	}
	if c, ok := s.derived.wrongEK[alg]; ok {
		return c
	}
	c := s.wrongEKCert(alg)
	s.derived.wrongEK[alg] = c
	return c
}

// wrongEKCert builds the substitute certificate FaultWrongEKCert serves for alg.
func (s *TPM) wrongEKCert(alg EKAlg) []byte {
	if alg == EKMLKEM768 {
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil
		}
		serial, err := s.newSerial()
		if err != nil {
			return nil
		}
		now := s.cfg.clock().Truncate(time.Second)
		cert, err := s.issueEKCertificate(k.EncapsulationKey(), serial, now.Add(-time.Hour), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
		if err != nil {
			return nil
		}
		return cert
	}
	tmpl := ekTemplate(alg)
	label := "tpmsim/fault/wrong_ek/" + alg.String()
	priv, err := s.newKeyFromTemplate(&tmpl, label)
	if err != nil {
		return nil
	}
	if err := fillUnique(&tmpl, priv); err != nil {
		return nil
	}
	serial, err := s.newSerial()
	if err != nil {
		return nil
	}
	now := s.cfg.clock().Truncate(time.Second)
	cert, err := s.issueEKCertificate(priv.Public(), serial, now.Add(-time.Hour), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	if err != nil {
		return nil
	}
	return cert
}

// clonePublic returns an independent copy of a supported EK public key.
func clonePublic(k crypto.PublicKey) crypto.PublicKey {
	if k == nil {
		return nil
	}
	if pk, ok := k.(*mlkem.EncapsulationKey768); ok {
		clone, _ := mlkem.NewEncapsulationKey768(pk.Bytes())
		return clone
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return k
	}
	out, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return k
	}
	return out
}

// issueEKCertificate uses identical vendor and issuer fields for the ordinary
// certificate and the alternate certificate used in mismatch tests.
func (s *TPM) issueEKCertificate(public crypto.PublicKey, serial *big.Int, start, end time.Time) ([]byte, error) {
	ca := s.device.ekCA
	vendor := s.cfg.vendor
	return ekcert.Issue(ca.Cert, ca.Key, ekcert.Leaf{
		Public: public, Serial: serial, NotBefore: start, NotAfter: end,
		Manufacturer: vendor.Manufacturer, Model: vendor.Model, FirmwareVersion: vendor.FirmwareVersion,

		Algorithms: ekCredentialAlgorithms(s.cfg.ekAlgs),
	})
}

func ekCredentialAlgorithms(algs []EKAlg) []asn1.ObjectIdentifier {
	if !slices.Contains(algs, EKMLKEM768) {
		return nil
	}
	var algorithms []asn1.ObjectIdentifier
	for _, alg := range algs {
		switch alg {
		case EKRSA2048:
			algorithms = append(algorithms, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
		case EKECCP256:
			algorithms = append(algorithms, asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
		case EKMLKEM768:
			algorithms = append(algorithms, ekcert.OIDMLKEM768)
		}
	}
	return algorithms
}
