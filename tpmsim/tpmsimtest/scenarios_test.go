package tpmsimtest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/tpmsimtest"
	"github.com/google/go-tpm/tpm2"
)

func pcr7() tpm2.TPMLPCRSelection {
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(7)},
	}}
}

func TestMeasuredBoot(t *testing.T) {
	source := tpmsimtest.New(t)
	tpmsimtest.MeasureSHA256(t, source.Transport(), 7, []byte("previous boot"))
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	provisioned := tpmsimtest.Checkpoint(t, source)

	device := tpmsimtest.New(t, provisioned)
	tr := device.Transport()
	tpmsimtest.MeasureSHA256(t, tr, 7, []byte("firmware"), []byte("boot policy"))
	read, err := (tpm2.PCRRead{PCRSelectionIn: pcr7()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}

	// PCR 7 starts at zero on reopen. Each extend hashes old || eventDigest.
	firmware := sha256.Sum256([]byte("firmware"))
	policy := sha256.Sum256([]byte("boot policy"))
	first := sha256.Sum256(append(make([]byte, sha256.Size), firmware[:]...))
	want := sha256.Sum256(append(first[:], policy[:]...))
	if len(read.PCRValues.Digests) != 1 || !bytes.Equal(read.PCRValues.Digests[0].Buffer, want[:]) {
		t.Fatal("PCR 7 did not reflect the two events in order")
	}
}

func TestPCRPolicy(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPlatformCommands()
	device, err := tpmsim.NewBuilder().Profile(profile).Trace(16).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	tr := device.Transport()
	tpmsimtest.MeasureSHA256(t, tr, 7, []byte("boot policy"))
	session, closeSession, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()

	assertion := tpm2.PolicyPCR{PolicySession: session.Handle(), Pcrs: pcr7()}
	if _, err := assertion.Execute(tr); err != nil {
		t.Fatal(err)
	}
	tpmsimtest.MeasureSHA256(t, tr, 7, []byte("policy changed"))
	if _, err := assertion.Execute(tr); !errors.Is(err, tpm2.TPMRCPCRChanged) {
		t.Fatalf("stale policy: got %v, want TPM_RC_PCR_CHANGED", err)
	}

	_, page, err := device.Capture(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 2 || page.Records[0].Command != uint32(tpm2.TPMCCPCRExtend) ||
		page.Records[1].Command != uint32(tpm2.TPMCCPolicyPCR) {
		t.Fatal("expected PCR_Extend followed by PolicyPCR in the trace")
	}
}

func TestLoadedKey(t *testing.T) {
	tr := tpmsimtest.New(t).Transport()
	key, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	defer (tpm2.FlushContext{FlushHandle: key.ObjectHandle}).Execute(tr)

	public, err := (tpm2.ReadPublic{ObjectHandle: key.ObjectHandle}).Execute(tr)
	if err != nil || !bytes.Equal(public.Name.Buffer, key.Name.Buffer) {
		t.Fatalf("expected the loaded primary's Name: %v", err)
	}
}

func TestRetryOnce(t *testing.T) {
	device := tpmsimtest.New(t)
	remove := device.Inject(tpmsim.Fault{
		Kind: tpmsim.FaultRetry, Times: 1,
		Match: func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCPCRRead },
	})
	defer remove()
	tr := device.Transport()
	tpmsimtest.MeasureSHA256(t, tr, 7, []byte("boot policy"))
	read := tpm2.PCRRead{PCRSelectionIn: pcr7()}
	if _, err := read.Execute(tr); !errors.Is(err, tpm2.TPMRCRetry) {
		t.Fatalf("first read: got %v, want TPM_RC_RETRY", err)
	}
	if _, err := read.Execute(tr); err != nil {
		t.Fatal(err)
	}
}

func TestWrongEK(t *testing.T) {
	root, vendor := tpmsimtest.NewVendor(t, tpmsim.Vendor{Manufacturer: "TEST"})
	device := tpmsimtest.New(t, vendor, tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
	for _, fixture := range device.EKFixtures() {
		if !fixture.KeyMismatch {
			continue
		}
		leaf, err := x509.ParseCertificate(fixture.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if len(fixture.Chain) != 1 {
			t.Fatal("expected the test vendor's intermediate certificate")
		}
		issuer, err := x509.ParseCertificate(fixture.Chain[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := issuer.CheckSignatureFrom(root); err != nil {
			t.Fatal(err)
		}
		if err := leaf.CheckSignatureFrom(issuer); err != nil {
			t.Fatal(err)
		}
		if leaf.PublicKey.(*ecdsa.PublicKey).Equal(fixture.Public) {
			t.Fatal("expected a certificate for a different EK")
		}
		return
	}
	t.Fatal("missing mismatch fixture")
}

func TestPersistentKeyCheckpoint(t *testing.T) {
	source := tpmsimtest.NewPlatform(t)
	tr := source.Transport()
	key, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	const handle = tpm2.TPMHandle(0x81000001)
	_, err = (tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		PersistentHandle: handle,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}

	live := tpmsimtest.Checkpoint(t, source)
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	orderly := tpmsimtest.Checkpoint(t, source)
	for _, tc := range []struct {
		name  string
		image tpmsim.Option
		safe  bool
	}{
		{"orderly", orderly, true},
		{"power loss", live, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := tpmsimtest.NewPlatform(t, tc.image).Transport()
			public, err := (tpm2.ReadPublic{ObjectHandle: handle}).Execute(tr)
			if err != nil || !bytes.Equal(public.Name.Buffer, key.Name.Buffer) {
				t.Fatalf("expected the persisted primary's Name: %v", err)
			}
			clock, err := (tpm2.ReadClock{}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if got := clock.CurrentTime.ClockInfo.Safe; got != tc.safe {
				t.Fatalf("clockInfo.safe = %t, want %t", got, tc.safe)
			}
		})
	}
}
