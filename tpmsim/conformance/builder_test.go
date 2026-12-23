package conformance_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func openBuilderTPM(t *testing.T, b *tpmsim.Builder) *tpmsim.TPM {
	t.Helper()
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Builder.Open: %v", err)
	}
	if s == nil {
		t.Fatal("Builder.Open returned a nil TPM")
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func tpmPropertyValue(t *testing.T, s *tpmsim.TPM, id uint32) uint32 {
	t.Helper()
	r, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      id,
		PropertyCount: 1,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("GetCapability(%#x): %v", id, err)
	}
	props, err := r.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatalf("TPMProperties(%#x): %v", id, err)
	}
	if len(props.TPMProperty) != 1 || uint32(props.TPMProperty[0].Property) != id {
		t.Fatalf("GetCapability(%#x) returned %+v", id, props.TPMProperty)
	}
	return uint32(props.TPMProperty[0].Value)
}

func nvBufferMaxProperty(t *testing.T, s *tpmsim.TPM) int {
	t.Helper()
	return int(tpmPropertyValue(t, s, uint32(tpm2.TPMPTNVBufferMax)))
}

func defineBuilderNV(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle) {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   2048,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
}

func checkBuilderNV(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle, limit int) {
	t.Helper()
	tr := s.Transport()
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	payload := bytes.Repeat([]byte{0x5a}, limit)
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: payload}}).Execute(tr); err != nil {
		t.Fatalf("NV_Write(%d): %v", limit, err)
	}
	got, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: uint16(limit)}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read(%d): %v", limit, err)
	}
	if !bytes.Equal(got.Data.Buffer, payload) {
		t.Fatalf("NV_Read(%d) returned different bytes", limit)
	}
	over := make([]byte, limit+1)
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: over}}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("NV_Write(%d) = %v, want TPM_RC_VALUE", limit+1, err)
	}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: uint16(limit + 1)}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("NV_Read(%d) = %v, want TPM_RC_VALUE", limit+1, err)
	}
}

func TestBuilderProfileNVBufferMax(t *testing.T) {
	for _, limit := range []int{128, 768, 1024} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			b := tpmsim.NewBuilder().
				Profile(tpmsim.DefaultProfile().WithNVBufferMax(limit)).
				With(tpmsim.WithSeed([]byte("profile")))
			s := openBuilderTPM(t, b)
			if got := nvBufferMaxProperty(t, s); got != limit {
				t.Fatalf("TPM_PT_NV_BUFFER_MAX = %d, want %d", got, limit)
			}
			idx := tpm2.TPMHandle(0x01500070)
			defineBuilderNV(t, s, idx)
			checkBuilderNV(t, s, idx, limit)
		})
	}
	for _, tc := range []struct {
		name string
		b    *tpmsim.Builder
	}{
		{"default-builder", tpmsim.NewBuilder()},
		{"zero-profile", tpmsim.NewBuilder().Profile(tpmsim.Profile{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openBuilderTPM(t, tc.b)
			if got := nvBufferMaxProperty(t, s); got != 1024 {
				t.Fatalf("TPM_PT_NV_BUFFER_MAX = %d, want 1024", got)
			}
		})
	}
}

func TestBuilderRejectsInvalidProfile(t *testing.T) {
	for _, limit := range []int{0, -1, 1025, 2049} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			s, err := tpmsim.NewBuilder().
				Profile(tpmsim.DefaultProfile().WithNVBufferMax(limit)).
				Open()
			if err == nil {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("NVBufferMax(%d) was accepted", limit)
			}
			if s != nil {
				_ = s.Close()
				t.Fatal("failed Open returned a non-nil TPM")
			}
		})
	}
}

func TestBuilderReuseAndReopen(t *testing.T) {
	idx := tpm2.TPMHandle(0x01500070)
	b := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithNVBufferMax(768)).
		With(tpmsim.WithSeed([]byte("builder-reuse")))
	first := openBuilderTPM(t, b)
	if got := nvBufferMaxProperty(t, first); got != 768 {
		t.Fatalf("first TPM_PT_NV_BUFFER_MAX = %d, want 768", got)
	}
	defineBuilderNV(t, first, idx)
	checkBuilderNV(t, first, idx, 768)

	remove := first.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1})
	if err := getCapability(t, first); !errors.Is(err, tpm2.TPMRCRetry) {
		t.Fatalf("injected fault on first: %v, want TPM_RC_RETRY", err)
	}
	remove()

	// Changing the builder after Open does not alter the first instance.
	b.Profile(tpmsim.DefaultProfile().WithNVBufferMax(128))
	if got := nvBufferMaxProperty(t, first); got != 768 {
		t.Fatalf("first TPM_PT_NV_BUFFER_MAX changed to %d", got)
	}
	second := openBuilderTPM(t, b)
	if got := nvBufferMaxProperty(t, second); got != 128 {
		t.Fatalf("second TPM_PT_NV_BUFFER_MAX = %d, want 128", got)
	}
	if err := getCapability(t, second); err != nil {
		t.Fatalf("second inherited the first TPM's fault: %v", err)
	}
	if len(second.Events()) != 0 {
		t.Fatalf("second inherited %d events", len(second.Events()))
	}
	defineBuilderNV(t, second, idx)
	checkBuilderNV(t, second, idx, 128)

	// A state image keeps NV and EKs, while the selected profile is reapplied
	// on open rather than restored from the image.
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	img, err := first.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	reopened := openBuilderTPM(t, tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithNVBufferMax(128)).
		With(tpmsim.WithState(img)))
	if got := nvBufferMaxProperty(t, reopened); got != 128 {
		t.Fatalf("reopened TPM_PT_NV_BUFFER_MAX = %d, want 128", got)
	}
	checkBuilderNV(t, reopened, idx, 128)

	defaulted, err := tpmsim.Open(tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("default reopen: %v", err)
	}
	t.Cleanup(func() { _ = defaulted.Close() })
	if got := nvBufferMaxProperty(t, defaulted); got != 1024 {
		t.Fatalf("default reopen TPM_PT_NV_BUFFER_MAX = %d, want 1024", got)
	}
}

func TestBuilderOptionsOnceInOrderPerOpen(t *testing.T) {
	var seen []string
	maxObjects := 2
	b := tpmsim.NewBuilder().
		With(func(o *tpmsim.Options) {
			seen = append(seen, "first")
			o.MaxObjects = maxObjects
		}).
		With(func(o *tpmsim.Options) {
			seen = append(seen, "second")
			o.MaxSessions = 1
		})
	first := openBuilderTPM(t, b)
	if len(seen) != 2 || seen[0] != "first" || seen[1] != "second" {
		t.Fatalf("option call order = %v", seen)
	}
	if got := tpmPropertyValue(t, first, 0x204); got != 2 {
		t.Fatalf("first max objects = %d, want 2", got)
	}
	if got := tpmPropertyValue(t, first, 0x206); got != 1 {
		t.Fatalf("first max sessions = %d, want 1", got)
	}
	maxObjects = 4
	if got := tpmPropertyValue(t, first, 0x204); got != 2 {
		t.Fatalf("first max objects changed to %d after Open", got)
	}
	second := openBuilderTPM(t, b)
	if len(seen) != 4 || seen[2] != "first" || seen[3] != "second" {
		t.Fatalf("option calls across two Opens = %v", seen)
	}
	if got := tpmPropertyValue(t, second, 0x204); got != 4 {
		t.Fatalf("second max objects = %d, want 4", got)
	}
}
