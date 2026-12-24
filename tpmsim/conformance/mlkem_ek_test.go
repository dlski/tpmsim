package conformance_test

import (
	"bytes"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestMLKEMSelection(t *testing.T) {
	onlyECC := tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256})
	d, err := tpmsim.NewBuilder().WithMLKEM().Profile(tpmsim.DefaultProfile()).WithMLKEM().With(onlyECC).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	kemPrimary(t, d.Transport(), mlkem768.EKTemplate())
	if d.EKPublic(tpmsim.EKMLKEM768) != nil || d.EKCertificate(tpmsim.EKMLKEM768) != nil || d.EKPublic(tpmsim.EKECCP256) == nil {
		t.Fatal("explicit selection ignored")
	}
	if _, err := tpmsim.Open(tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKMLKEM768})); err == nil {
		t.Fatal("H-27 without WithMLKEM")
	}
}

func TestMLKEMEndorsement(t *testing.T) {
	d := kemDevice(t)
	for _, alg := range []tpmsim.EKAlg{tpmsim.EKRSA2048, tpmsim.EKECCP256, tpmsim.EKMLKEM768} {
		leaf, err := x509.ParseCertificate(d.EKCertificate(alg))
		if err != nil || leaf.CheckSignatureFrom(d.EKCA().Cert) != nil {
			t.Fatalf("invalid %s leaf: %v", alg, err)
		}
		checkEKAlgorithms(t, leaf)
	}
	cert := readH27(t, d.Transport())
	if cert.KeyUsage != x509.KeyUsageKeyEncipherment || !bytes.Equal(cert.Raw, d.EKCertificate(tpmsim.EKMLKEM768)) {
		t.Fatal("invalid H-27 NV certificate or usage")
	}
	check := func(d *tpmsim.TPM) mlkem768.Public {
		t.Helper()
		ek := kemPrimary(t, d.Transport(), mlkem768.EKTemplate())
		p, err := mlkem768.Parse(ek.OutPublic)
		if err != nil || !p.MatchesCertificate(cert) || !bytes.Equal(p.Unique, d.EKPublic(tpmsim.EKMLKEM768).(*mlkem.EncapsulationKey768).Bytes()) {
			t.Fatal("H-27 identity changed", err)
		}
		return p
	}
	p := check(d)
	remove := d.Inject(tpmsim.Fault{Kind: tpmsim.FaultWrongEKCert})
	wrong := readH27(t, d.Transport())
	remove()
	if wrong.CheckSignatureFrom(d.EKCA().Cert) != nil || p.MatchesCertificate(wrong) || !p.MatchesCertificate(readH27(t, d.Transport())) {
		t.Fatal("expected a signed substitute followed by the original certificate")
	}
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(d.Transport()); err != nil {
		t.Fatal(err)
	}
	check(d)
	if err := d.Reset(); err != nil {
		t.Fatal(err)
	}
	check(d)
	img, err := d.State()
	if err != nil {
		t.Fatal(err)
	}
	re := kemDevice(t, tpmsim.WithState(img))
	if !check(re).MatchesCertificate(readH27(t, re.Transport())) {
		t.Fatal("reopened certificate mismatch")
	}
}

func readH27(t *testing.T, tr transport.TPM) *x509.Certificate {
	t.Helper()
	const index = tpm2.TPMHandle(0x01c00062)
	info, err := (tpm2.NVReadPublic{NVIndex: index}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := info.NVPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	var der []byte
	for offset := uint16(0); offset < pub.DataSize; {
		size := min(uint16(512), pub.DataSize-offset)
		r, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: index, Name: info.NVName}, Offset: offset, Size: size}).Execute(tr)
		if err != nil || len(r.Data.Buffer) != int(size) {
			t.Fatal("NVRead", err)
		}
		der = append(der, r.Data.Buffer...)
		offset += size
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func checkEKAlgorithms(t *testing.T, leaf *x509.Certificate) {
	t.Helper()
	for _, ext := range leaf.Extensions {
		if ext.Id.String() != "2.5.29.9" {
			continue
		}
		var attrs []struct {
			ID     asn1.ObjectIdentifier
			Values [][]asn1.ObjectIdentifier `asn1:"set"`
		}
		if rest, err := asn1.Unmarshal(ext.Value, &attrs); err != nil || len(rest) != 0 {
			t.Fatal("invalid subject directory attributes", err)
		}
		for _, attr := range attrs {
			if attr.ID.String() != "2.23.133.2.26" {
				continue
			}
			if len(attr.Values) != 1 || len(attr.Values[0]) != 3 {
				t.Fatal("expected three issued families")
			}
			want := map[string]bool{"1.2.840.113549.1.1.1": true, "1.2.840.10045.3.1.7": true, "2.16.840.1.101.3.4.4.2": true}
			for _, oid := range attr.Values[0] {
				delete(want, oid.String())
			}
			if len(want) != 0 {
				t.Fatal("missing algorithms", want)
			}
			return
		}
	}
	t.Fatal("missing EKCredentialAlgorithmList")
}
