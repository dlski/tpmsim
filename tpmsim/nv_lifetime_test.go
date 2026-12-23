package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	stateimage "github.com/dlski/tpmsim/tpmsim/internal/image"
	"github.com/google/go-tpm/tpm2"
)

func TestNVDefinitionStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile Profile
	}{{"enrollment", DefaultProfile()}, {"platform", DefaultProfile().WithPlatformCommands()}} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewBuilder().Profile(tc.profile).With(WithSeed([]byte("nv-status"))).Open()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for i, a := range []tpm2.TPMANV{{Written: true}, {ReadLocked: true}, {WriteLocked: true}} {
				a.OwnerRead, a.OwnerWrite = true, true
				idx := tpm2.TPMHandle(0x01501a6e + i)
				pub := tpm2.TPMSNVPublic{NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, Attributes: a, DataSize: 1}
				_, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(s.Transport())
				if got, want := nvAuthNormalizationErrCode(t, err), uint32(tpm2.TPMRCAttributes)|0x240; got != want {
					t.Errorf("status %+v: rc=%#x, want %#x", a, got, want)
				}
				if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCHandle) {
					t.Errorf("after refused definition: %v", err)
				}
			}
		})
	}
}

// A client-owned definition can use the exact same handle as a former EK
// certificate. Neither platform visibility nor the EK fault should follow it.
func TestNVProvisionedLifetime(t *testing.T) {
	s := nvStoreTestOpen(t, true, "nv-lifetime", nil)
	idx := EKRSA2048.nvIndex()
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHPlatform, NVIndex: nvStoreTestNamed(t, s, idx)}).Execute(s.Transport()); err != nil {
		t.Fatal(err)
	}
	n := nvAuthNormalizationDefine(t, s.Transport(), idx, nil, nil, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, 1)
	n = nvAuthNormalizationWrite(t, s.Transport(), n, []byte{7})
	image, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range []*TPM{s, nvStoreTestOpen(t, true, "nv-reopen", image)} {
		tr := dev.Transport()
		snap, err := dev.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		for _, area := range snap.Persistent.NV {
			if area.ProvisionedEK != (area.Index == uint32(EKECCP256.nvIndex())) {
				t.Errorf("NV %#x: incorrect certificate origin after replacement", area.Index)
			}
		}
		remove := dev.Inject(Fault{Kind: FaultWrongEKCert, Times: 1})
		got, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
		remove()
		if err != nil || !bytes.Equal(got.NVName.Buffer, n.Name.Buffer) || len(dev.Events()) != 0 {
			t.Error("wrong EK fault applied to replacement index")
		}
		for _, on := range []byte{0, 1} {
			if rc := hierarchyTestRawRC(t, dev, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil, hierarchyTestControlParams(tpm2.TPMRHOwner, on)); rc != 0 {
				t.Fatal(rc)
			}
			_, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
			if on == 0 && !errors.Is(err, tpm2.TPMRCHandle) || on == 1 && err != nil {
				t.Errorf("owner enabled %d: %v", on, err)
			}
		}
		if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
			t.Errorf("owner index survived Clear: %v", err)
		}
		if _, err := (tpm2.NVReadPublic{NVIndex: EKECCP256.nvIndex()}).Execute(tr); err != nil {
			t.Fatalf("provisioned index missing: %v", err)
		}
	}
}

func TestNVImageWritten(t *testing.T) {
	s := nvStoreTestOpen(t, false, "nv-image-written", nil)
	data, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	img, err := decodeImage(data)
	if err != nil {
		t.Fatal(err)
	}
	img.NV[0].Written = !img.NV[0].Written
	data, err = stateimage.Encode(img)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).With(WithState(data)).Open()
	if bad != nil {
		defer bad.Close()
	}
	if !errors.Is(err, ErrState) {
		t.Fatalf("inconsistent image: %v, want ErrState", err)
	}
}

// Pre-origin images may omit PLATFORMCREATE on a real EK certificate.
// Preserve its public Name. A different payload at the other EK handle
// must not inherit that exception, even with an otherwise matching template.
func TestLegacyEKArea(t *testing.T) {
	s := nvStoreTestOpen(t, false, "legacy-ek-area", nil)
	data, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	img, err := decodeImage(data)
	if err != nil {
		t.Fatal(err)
	}
	kept, removed := EKRSA2048.nvIndex(), EKECCP256.nvIndex()
	for i := range img.NV {
		n := &img.NV[i]
		n.Origin = nvUnknown
		pub, err := tpm2.Unmarshal[tpm2.TPMSNVPublic](n.Public)
		if err != nil {
			t.Fatal(err)
		}
		pub.Attributes.PlatformCreate = false
		n.Public = tpm2.Marshal(*pub)
		if n.Index == uint32(removed) {
			n.Data[0] ^= 1
		}
	}
	data, err = stateimage.Encode(img)
	if err != nil {
		t.Fatal(err)
	}
	dev := nvStoreTestOpen(t, false, "legacy-ek-restore", data)
	tr := dev.Transport()
	name := nvStoreTestNamed(t, dev, kept)
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: name}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVAuthorization) {
		t.Fatalf("owner deleting provisioned EK: %v", err)
	}
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if got := nvStoreTestNamed(t, dev, kept); !bytes.Equal(got.Name.Buffer, name.Name.Buffer) {
		t.Fatal("Name changed on Clear")
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: removed}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("non-certificate area after Clear: %v", err)
	}
}
