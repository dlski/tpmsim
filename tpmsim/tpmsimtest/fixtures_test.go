package tpmsimtest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/tpmsimtest"
	"github.com/google/go-tpm/tpm2"
)

func TestVendorTrust(t *testing.T) {
	id := tpmsim.Vendor{Manufacturer: "TEST", Model: "Test part 1"}
	root, manufacture := tpmsimtest.NewVendor(t, id)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, other := tpmsimtest.NewVendor(t, id)
	at := time.Unix(1600000000, 0)
	open := func(option tpmsim.Option) *tpmsim.TPM {
		t.Helper()
		return tpmsimtest.New(t, option, tpmsim.WithClock(func() time.Time { return at }),
			tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
	}
	first, second, unrelated := open(manufacture), open(manufacture), open(other)
	if first.EKPublic(tpmsim.EKECCP256).(*ecdsa.PublicKey).Equal(second.EKPublic(tpmsim.EKECCP256)) {
		t.Fatal("devices from one vendor shared an EK")
	}

	// All three devices claim the same manufacturer. Check issuer trust
	// independently of the claim and the leaf's binding to the EK.
	for _, d := range []*tpmsim.TPM{first, second, unrelated} {
		cap, err := (tpm2.GetCapability{
			Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1,
		}).Execute(d.Transport())
		if err != nil {
			t.Fatal(err)
		}
		props, err := cap.CapabilityData.Data.TPMProperties()
		if err != nil || len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != tpm2.TPMPTManufacturer ||
			props.TPMProperty[0].Value != binary.BigEndian.Uint32([]byte(id.Manufacturer)) {
			t.Fatal("wrong manufacturer property", err)
		}

		leaf, err := x509.ParseCertificate(d.EKCertificate(tpmsim.EKECCP256))
		if err != nil {
			t.Fatal(err)
		}
		if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(d.EKPublic(tpmsim.EKECCP256)) {
			t.Fatal("EK mismatch")
		}
		if len(leaf.IssuingCertificateURL) != 1 {
			t.Fatal("expected one local issuer URL")
		}
		der, err := d.IssuerCertificate(leaf.IssuingCertificateURL[0])
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := leaf.CheckSignatureFrom(issuer); err != nil {
			t.Fatal(err)
		}
		_, err = issuer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if d == unrelated {
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &unknown) {
				t.Fatalf("same name, different issuer: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointForksProvisionedDevice(t *testing.T) {
	root, vendor := tpmsimtest.NewVendor(t, tpmsim.Vendor{Manufacturer: "TEST"})
	source := tpmsimtest.New(t, vendor, tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
	const idx = tpm2.TPMHandle(0x01500071)
	pub := tpm2.TPMSNVPublic{
		NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, DataSize: 1,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true},
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(source.Transport()); err != nil {
		t.Fatal(err)
	}
	index := func(d *tpmsim.TPM) tpm2.NamedHandle {
		t.Helper()
		r, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(d.Transport())
		if err != nil {
			t.Fatal(err)
		}
		return tpm2.NamedHandle{Handle: idx, Name: r.NVName}
	}
	write := func(d *tpmsim.TPM, value byte) {
		t.Helper()
		_, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: index(d), Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte{value}}}).Execute(d.Transport())
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(d *tpmsim.TPM, want byte) {
		t.Helper()
		read, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: index(d), Size: 1}).Execute(d.Transport())
		if err != nil || !bytes.Equal(read.Data.Buffer, []byte{want}) {
			t.Fatalf("NV_Read: want %d, err=%v", want, err)
		}
	}

	write(source, 1)
	provisioned := tpmsimtest.Checkpoint(t, source)
	write(source, 2)
	a := tpmsimtest.New(t, provisioned)
	check(a, 1)
	write(a, 3)
	b := tpmsimtest.New(t, provisioned)
	check(b, 1)
	check(source, 2)
	check(a, 3)
	for _, d := range []*tpmsim.TPM{a, b} {
		if !bytes.Equal(source.EKCertificate(tpmsim.EKECCP256), d.EKCertificate(tpmsim.EKECCP256)) {
			t.Fatal("restored a different EK certificate")
		}
		chain := d.EKCA().Chain
		if len(chain) != 1 || !chain[0].Equal(root) {
			t.Fatal("lost original root")
		}
	}
}
