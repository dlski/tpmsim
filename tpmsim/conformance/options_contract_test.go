package conformance_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func TestDeviceOptions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		option tpmsim.Option
	}{
		{"nil option", nil},
		{"unknown EK", tpmsim.WithEKAlgs([]tpmsim.EKAlg{99})},
		{"duplicate EK", tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256, tpmsim.EKECCP256})},
		{"short manufacturer", tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "ABC"})},
		{"non-ASCII manufacturer", tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "AéB"})},
		{"long model", tpmsim.WithVendor(tpmsim.Vendor{Model: "0123456789abcdef0"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := tpmsim.NewBuilder().With(tc.option).Open()
			if s != nil {
				_ = s.Close()
			}
			if err == nil || s != nil {
				t.Fatalf("invalid option opened a device: %v", err)
			}
		})
	}
	s, err := tpmsim.Open(tpmsim.WithEKAlgs([]tpmsim.EKAlg{}),
		tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "TEST", Model: "0123456789abcdef"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.EKPublic(tpmsim.EKRSA2048) == nil || s.EKPublic(tpmsim.EKECCP256) == nil {
		t.Fatal("empty list should select both default EKs")
	}
}

func TestRestoreUsesImageIdentity(t *testing.T) {
	s, err := tpmsim.Open(tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}), tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "TEST"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	image, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := tpmsim.NewBuilder().Inspect().With(tpmsim.WithState(image), tpmsim.WithEKAlgs([]tpmsim.EKAlg{99}), tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "INVALID"})).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	snap, err := restored.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Persistent.Vendor.Manufacturer != "TEST" || restored.EKPublic(tpmsim.EKRSA2048) != nil || !bytes.Equal(s.EKCertificate(tpmsim.EKECCP256), restored.EKCertificate(tpmsim.EKECCP256)) {
		t.Fatal("restore changed the vendor or provisioned EKs")
	}
}

func TestFaultContract(t *testing.T) {
	s, err := tpmsim.Open(tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, kind := range []string{tpmsim.FaultClockRollback, tpmsim.FaultClockJump, tpmsim.FaultSlow} {
		t.Run(kind, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("accepted negative duration")
				}
			}()
			s.Inject(tpmsim.Fault{Kind: kind, Delay: -time.Millisecond})
		})
	}
	read := func() error {
		_, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1, 0, 0}},
		}}}).Execute(s.Transport())
		return err
	}
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry})
	for range 2 {
		if err := read(); !errors.Is(err, tpm2.TPMRCRetry) {
			t.Fatalf("expected RETRY, got %v", err)
		}
	}
	remove()
	if err := read(); err != nil {
		t.Fatal(err)
	}
	if got := len(s.Events()); got != 2 {
		t.Fatalf("recorded %d fault events, want 2", got)
	}
}

func TestEKChainContract(t *testing.T) {
	source, err := tpmsim.Open(tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	ca := source.EKCA()
	ca.Chain = append(ca.Chain, nil)
	if s, err := tpmsim.Open(tpmsim.WithEKCA(ca), tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256})); s != nil || !errors.Is(err, tpmsim.ErrState) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("nil certificate in chain: %v", err)
	}
}
