package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"example.org/tpmsim"
	"example.org/tpmsim/tpmsimtest"
	"github.com/google/go-tpm/tpm2"
)

// These tests cover the smaller contracts of the package: error paths, closed
// handles, the state image, and the aliasing guarantees on returned data.

func TestOpenErrorPaths(t *testing.T) {
	if _, err := tpmsim.Open(tpmsim.WithState([]byte("not a state image at all"))); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("foreign image: %v, want ErrState", err)
	}
	if _, err := tpmsim.Open(tpmsim.WithState([]byte("TPMSIMv1"))); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("truncated image: %v, want ErrState", err)
	}
	if _, err := tpmsim.Open(tpmsim.WithEKCA(&tpmsim.CA{})); err == nil {
		t.Fatal("an EKCA with no Cert or Key was accepted")
	}
	// A state path that exists but is not readable as an image is an error.
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.state")
	if err := os.WriteFile(path, []byte("nonsense"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tpmsim.Open(tpmsim.WithStatePath(path)); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("bad state path: %v, want ErrState", err)
	}
}

func TestNewFailsTheTest(t *testing.T) {
	// New registers a cleanup and fails the test on error; a successful call is
	// what every other test relies on.
	s := tpmsimtest.New(t, tpmsim.WithSeed([]byte("new")))
	if s == nil {
		t.Fatal("New returned nil")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close is idempotent.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestTransportAndRWCloseTheTPM(t *testing.T) {
	s := tpmsimtest.New(t)
	tr := s.Transport()
	if err := tr.Close(); err != nil {
		t.Fatalf("transport Close: %v", err)
	}
	if _, err := tr.Send([]byte{0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 1, 0x7a}); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Send after transport Close: %v", err)
	}

	r := tpmsimtest.New(t)
	rw := r.RW()
	if err := rw.Close(); err != nil {
		t.Fatalf("rw Close: %v", err)
	}
	if _, err := rw.Write([]byte{0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 1, 0x7a}); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Write after rw Close: %v", err)
	}
}

func TestStatePathManufacturesWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fresh.state")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the state file exists before the first Close")
	}
	s := tpmsimtest.New(t, tpmsim.WithStatePath(path), tpmsim.WithSeed([]byte("fresh")))
	// The file appears only at Close.
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the state file appeared before Close")
	}
	ek := s.EKPublic(tpmsim.EKRSA2048)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the state file is missing after Close: %v", err)
	}
	// An existing file wins over State.
	other := newTPM(t, tpmsim.WithSeed([]byte("other")))
	otherImg, err := other.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re, err := tpmsim.Open(tpmsim.WithStatePath(path), tpmsim.WithState(otherImg))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re.Close()
	if !publicEqual(re.EKPublic(tpmsim.EKRSA2048), ek) {
		t.Fatal("the existing state file did not win over State")
	}
}

func TestReturnedDataIsACopy(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("copies")))
	cert := s.EKCertificate(tpmsim.EKRSA2048)
	cert[0] ^= 0xff
	if bytes.Equal(cert, s.EKCertificate(tpmsim.EKRSA2048)) {
		t.Fatal("EKCertificate returns a live slice")
	}
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1})
	defer remove()
	if err := getCapability(t, s); !errors.Is(err, tpm2.TPMRCRetry) {
		t.Fatalf("GetCapability: %v", err)
	}
	ev := s.Events()
	ev[0].Kind = "tampered"
	ev[0].Detail["rc"] = "tampered"
	if got := s.Events()[0]; got.Kind == "tampered" || got.Detail["rc"] == "tampered" {
		t.Fatal("Events returns a live view of the log")
	}
	before, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	before[len(before)-1] ^= 0xff
	after, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("State returns a live slice")
	}
}

func TestPCRBanksAndSelection(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	// Every implemented bank is reported and readable.
	r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, Property: 0, PropertyCount: 16}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	sel, err := r.CapabilityData.Data.AssignedPCR()
	if err != nil {
		t.Fatalf("AssignedPCR: %v", err)
	}
	if len(sel.PCRSelections) != 4 {
		t.Fatalf("reported %d PCR banks, want 4", len(sel.PCRSelections))
	}
	for _, one := range sel.PCRSelections {
		if len(one.PCRSelect) != 3 {
			t.Fatalf("bank %v has a %d-byte mask", one.Hash, len(one.PCRSelect))
		}
		pr, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{one}}}).Execute(tr)
		if err != nil {
			t.Fatalf("PCR_Read for bank %v: %v", one.Hash, err)
		}
		// The reference caps a single read at eight digests.
		if len(pr.PCRValues.Digests) != 8 {
			t.Fatalf("bank %v: %d digests, want 8", one.Hash, len(pr.PCRValues.Digests))
		}
	}
	// A short mask is refused, as on the reference.
	if _, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01}},
	}}}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("PCR_Read with a 1-byte mask: %v, want TPM_RC_VALUE", err)
	}
	// An unimplemented bank is skipped rather than failing.
	if _, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA3256, PCRSelect: []byte{0x01, 0x00, 0x00}},
	}}}).Execute(tr); err != nil {
		t.Fatalf("PCR_Read for an unimplemented bank: %v", err)
	}
}

func TestStartupAndShutdownByTheCaller(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); !errors.Is(err, tpm2.TPMRCInitialize) {
		t.Fatalf("Startup: %v, want TPM_RC_INITIALIZE", err)
	}
	// A caller Shutdown(STATE) is recorded; the TPM keeps answering and the
	// next snapshot resumes as a restart.
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatalf("Shutdown(STATE): %v", err)
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability after Shutdown: %v", err)
	}
	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	now := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	re, err := tpmsim.Open(tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re.Close()
	if cs := clockState(t, re); cs.ResetCount != 0 || cs.RestartCount != 1 || !cs.Safe {
		t.Fatalf("after Shutdown(STATE): %+v, want reset 0, restart 1, safe", cs)
	}
	// A caller Shutdown(CLEAR) resumes as a reset.
	s2 := newTPM(t)
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(s2.Transport()); err != nil {
		t.Fatalf("Shutdown(CLEAR): %v", err)
	}
	img2, err := s2.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re2, err := tpmsim.Open(tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithState(img2))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re2.Close()
	if cs := clockState(t, re2); cs.ResetCount != 1 || cs.RestartCount != 0 || !cs.Safe {
		t.Fatalf("after Shutdown(CLEAR): %+v, want reset 1, restart 0, safe", cs)
	}
}

func TestNVCommandResponseCodes(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	idx := tpm2.TPMHandle(0x01500060)
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   2048,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	// Reading an unwritten index is NV_UNINITIALIZED, before the size checks.
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1024}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVUninitialized) {
		t.Fatalf("read of an unwritten index: %v, want TPM_RC_NV_UNINITIALIZED", err)
	}
	// The brief fixes TPM_RC_VALUE for an oversize write; the reference answers
	// TPM_RC_SIZE. The brief's value is the published default.
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: make([]byte, 1025)}}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("a 1025-byte write: %v, want TPM_RC_VALUE", err)
	}
	// Exactly 1024 bytes is accepted.
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: make([]byte, 1024)}}).Execute(tr); err != nil {
		t.Fatalf("a 1024-byte write: %v, want success", err)
	}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1024}).Execute(tr); err != nil {
		t.Fatalf("a 1024-byte read: %v, want success", err)
	}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1025}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("a 1025-byte read: %v, want TPM_RC_VALUE", err)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("x")}, Offset: 2049}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("write past the end: %v, want TPM_RC_VALUE", err)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: make([]byte, 100)}, Offset: 2000}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVRange) {
		t.Fatalf("write over the end: %v, want TPM_RC_NV_RANGE", err)
	}
	// Redefining an index is NV_DEFINED.
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVDefined) {
		t.Fatalf("redefine: %v, want TPM_RC_NV_DEFINED", err)
	}
	// An undefined index is TPM_RC_HANDLE for the index handle.
	missing := tpm2.NamedHandle{Handle: 0x01500061, Name: tpm2.TPM2BName{Buffer: []byte{0, 0x0b, 1, 2, 3}}}
	if _, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: missing, Size: 1}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("read of an undefined index: %v, want TPM_RC_HANDLE", err)
	}
	// An index that does not allow the authorization is refused.
	strict := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(0x01500062), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, NoDA: true}, DataSize: 4,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(strict)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: 0x01500062, Name: nrp.NVName}, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("x")}}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVAuthorization) {
		t.Fatalf("write without owner authority: %v, want TPM_RC_NV_AUTHORIZATION", err)
	}
	// A platform-created index cannot be undefined with owner authority.
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: named}).Execute(tr); err != nil {
		t.Fatalf("NV_UndefineSpace: %v", err)
	}
	ekName, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(0x01C00002)}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic of the EK certificate index: %v", err)
	}
	ekIdx := tpm2.NamedHandle{Handle: 0x01C00002, Name: ekName.NVName}
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: ekIdx}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVAuthorization) {
		t.Fatalf("undefining the EK certificate index: %v, want TPM_RC_NV_AUTHORIZATION", err)
	}
}

// TestCapabilityHandles pins the handle paging rule against the reference's
// observed behaviour: the namespace comes from the high byte of Property, the
// lower bound is inclusive inside that namespace, the list is sorted and paged,
// and MoreData says whether an eligible handle remains.
func TestCapabilityHandles(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()

	// permanent is the seven implemented permanent handles, ascending.
	permanent := []uint32{
		uint32(tpm2.TPMRHOwner), uint32(tpm2.TPMRHNull), uint32(tpm2.TPMRSPW),
		uint32(tpm2.TPMRHLockout), uint32(tpm2.TPMRHEndorsement),
		uint32(tpm2.TPMRHPlatform), uint32(tpm2.TPMRHPlatformNV),
	}
	for _, tc := range []struct {
		name     string
		property uint32
		count    uint32
		want     []uint32
		more     bool
	}{
		{"permanent-namespace", 0x40000000, 8, permanent, false},
		{"transient-namespace-empty", 0x80000000, 8, nil, false},
		{"pcr-from-8", 8, 8, []uint32{8, 9, 10, 11, 12, 13, 14, 15}, true},
		{"pcr-from-16", 16, 8, []uint32{16, 17, 18, 19, 20, 21, 22, 23}, false},
		// 0x40 has high byte 0x00, so it is the PCR namespace with a start
		// beyond the last PCR: empty, and nothing remains.
		{"pcr-past-the-end", 0x40, 8, nil, false},
		{"count-zero-pages-nothing", 0, 0, nil, true},
		{"pcr-page-zero", 0, 8, []uint32{0, 1, 2, 3, 4, 5, 6, 7}, true},
		{"pcr-last-page", 16, 24, []uint32{16, 17, 18, 19, 20, 21, 22, 23}, false},
	} {
		r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: tc.property, PropertyCount: tc.count}).Execute(tr)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		h, err := r.CapabilityData.Data.Handles()
		if err != nil {
			t.Fatalf("%s: Handles: %v", tc.name, err)
		}
		if len(h.Handle) != len(tc.want) {
			t.Errorf("%s: %d handles, want %d (%v)", tc.name, len(h.Handle), len(tc.want), h.Handle)
			continue
		}
		for i, want := range tc.want {
			if uint32(h.Handle[i]) != want {
				t.Errorf("%s: handle %d is %#x, want %#x", tc.name, i, uint32(h.Handle[i]), want)
			}
		}
		if bool(r.MoreData) != tc.more {
			t.Errorf("%s: MoreData %v, want %v", tc.name, r.MoreData, tc.more)
		}
	}

	// A sparse NV namespace pages in ascending order and reports MoreData.
	for _, idx := range []uint32{0x01500030, 0x01500010, 0x01500020} {
		pub := tpm2.TPMSNVPublic{NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256, DataSize: 4}
		if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
			t.Fatalf("NV_DefineSpace(%#x): %v", idx, err)
		}
	}
	// The two manufactured EK indices plus the three just defined.
	r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x01000000, PropertyCount: 64}).Execute(tr)
	if err != nil {
		t.Fatalf("NV namespace: %v", err)
	}
	h, _ := r.CapabilityData.Data.Handles()
	want := []uint32{0x01C00002, 0x01C0000A, 0x01500010, 0x01500020, 0x01500030}
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	if len(h.Handle) != len(want) {
		t.Fatalf("NV namespace returned %v, want %v", h.Handle, want)
	}
	for i := range want {
		if uint32(h.Handle[i]) != want[i] {
			t.Fatalf("NV namespace returned %v, want %v", h.Handle, want)
		}
	}
	if r.MoreData {
		t.Error("NV namespace: MoreData set with the whole list returned")
	}
	// An inclusive lower bound inside the NV namespace.
	r, err = (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x01500020, PropertyCount: 64}).Execute(tr)
	if err != nil {
		t.Fatalf("NV lower bound: %v", err)
	}
	h, _ = r.CapabilityData.Data.Handles()
	wantFrom := []uint32{0x01500020, 0x01500030, 0x01C00002, 0x01C0000A}
	if len(h.Handle) != len(wantFrom) {
		t.Fatalf("NV lower bound returned %v, want %v", h.Handle, wantFrom)
	}
	for i := range wantFrom {
		if uint32(h.Handle[i]) != wantFrom[i] {
			t.Fatalf("NV lower bound returned %v, want %v", h.Handle, wantFrom)
		}
	}

	// Transient objects appear once loaded, page from a lower bound, and vanish
	// after FlushContext.
	first := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	second := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	r, err = (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x80000000, PropertyCount: 1}).Execute(tr)
	if err != nil {
		t.Fatalf("transient namespace: %v", err)
	}
	h, _ = r.CapabilityData.Data.Handles()
	if len(h.Handle) != 1 || h.Handle[0] != first.ObjectHandle || !r.MoreData {
		t.Fatalf("transient page 1 = %v more=%v", h.Handle, r.MoreData)
	}
	r, err = (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(first.ObjectHandle) + 1, PropertyCount: 8}).Execute(tr)
	if err != nil {
		t.Fatalf("transient namespace: %v", err)
	}
	h, _ = r.CapabilityData.Data.Handles()
	if len(h.Handle) != 1 || h.Handle[0] != second.ObjectHandle || r.MoreData {
		t.Fatalf("transient page 2 = %v more=%v", h.Handle, r.MoreData)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: first.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	r, err = (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x80000000, PropertyCount: 8}).Execute(tr)
	if err != nil {
		t.Fatalf("transient namespace after flush: %v", err)
	}
	h, _ = r.CapabilityData.Data.Handles()
	if len(h.Handle) != 1 || h.Handle[0] != second.ObjectHandle {
		t.Fatalf("after flush the transient list is %v, want only %v", h.Handle, second.ObjectHandle)
	}

	// A property whose high byte is not a handle namespace is TPM_RC_HANDLE.
	if _, err := (tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x99000000, PropertyCount: 8}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("unknown handle namespace: %v, want TPM_RC_HANDLE", err)
	}
}

// TestTransientObjectHandlesReuseSlots pins how transient object handles name
// slots. The reference reuses the lowest free slot, so handles stay inside the
// object slot range and an empty slot answers TPM_RC_REFERENCE_H, not an
// unknown handle type.
func TestTransientObjectHandlesReuseSlots(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()

	// Creating and flushing one primary repeatedly reuses the first slot.
	for i := 0; i < 5; i++ {
		k := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
		if k.ObjectHandle != 0x80000000 {
			t.Fatalf("create %d: handle %#x, want 0x80000000", i, uint32(k.ObjectHandle))
		}
		if _, err := (tpm2.FlushContext{FlushHandle: k.ObjectHandle}).Execute(tr); err != nil {
			t.Fatalf("FlushContext %d: %v", i, err)
		}
	}

	// Three loaded objects fill the three slots; flushing the middle one frees
	// only that handle, and the next object takes it.
	a := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	b := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	c := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	if a.ObjectHandle != 0x80000000 || b.ObjectHandle != 0x80000001 || c.ObjectHandle != 0x80000002 {
		t.Fatalf("loaded handles %#x %#x %#x, want 0x80000000 0x80000001 0x80000002",
			uint32(a.ObjectHandle), uint32(b.ObjectHandle), uint32(c.ObjectHandle))
	}
	if _, err := (tpm2.FlushContext{FlushHandle: b.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(middle): %v", err)
	}
	d := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	if d.ObjectHandle != b.ObjectHandle {
		t.Fatalf("an object loaded after flushing the middle slot got %#x, want %#x", uint32(d.ObjectHandle), uint32(b.ObjectHandle))
	}
	// The reused handle now names the object that took the slot.
	if got, err := (tpm2.ReadPublic{ObjectHandle: d.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("ReadPublic of the reused handle: %v", err)
	} else if !bytes.Equal(got.Name.Buffer, d.Name.Buffer) {
		t.Fatalf("the reused handle names %x, want the new object %x", got.Name.Buffer, d.Name.Buffer)
	}
	// A flushed object leaves an empty slot, which is TPM_RC_REFERENCE_H0 for
	// ReadPublic's single handle.
	if _, err := (tpm2.FlushContext{FlushHandle: c.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(c): %v", err)
	}
	if _, err := (tpm2.ReadPublic{ObjectHandle: c.ObjectHandle}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("ReadPublic of an empty transient slot: %v, want TPM_RC_REFERENCE_H0", err)
	}
	// A handle past the last slot is still TPM_RC_VALUE.
	if _, err := (tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(0x80000003)}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("ReadPublic past the last slot: %v, want TPM_RC_VALUE", err)
	}

}

// TestPolicySessionHandlesReuseSlots pins how policy session handles name
// context array entries: the lowest free handle is reused, over more than the
// 64 policy session handles the reference has.
func TestPolicySessionHandlesReuseSlots(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()

	for i := 0; i < 70; i++ {
		r, err := (tpm2.StartAuthSession{
			TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
			NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
			SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
			AuthHash: tpm2.TPMAlgSHA256,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("StartAuthSession %d: %v", i, err)
		}
		if r.SessionHandle != 0x03000000 {
			t.Fatalf("session %d: handle %#x, want 0x03000000", i, uint32(r.SessionHandle))
		}
		if _, err := (tpm2.FlushContext{FlushHandle: r.SessionHandle}).Execute(tr); err != nil {
			t.Fatalf("FlushContext(session %d): %v", i, err)
		}
	}
	// The dropped session handle names an empty policy session slot.
	if _, err := (tpm2.PolicyGetDigest{PolicySession: tpm2.TPMHandle(0x03000000)}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("PolicyGetDigest of a flushed session handle: %v, want TPM_RC_REFERENCE_H0", err)
	}
}

func TestHashAlgorithmsAndHierarchies(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512} {
		r, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: alg, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
		if err != nil {
			t.Fatalf("Hash(%v): %v", alg, err)
		}
		if len(r.OutHash.Buffer) != digestLen(alg) {
			t.Fatalf("Hash(%v) returned %d bytes", alg, len(r.OutHash.Buffer))
		}
	}
	// An unimplemented hash algorithm is TPM_RC_VALUE for hashAlg.
	if _, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: tpm2.TPMAlgSHA3256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("Hash with an unimplemented algorithm: %v, want TPM_RC_VALUE", err)
	}
	// The null hierarchy produces a null ticket.
	r, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHNull}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash with TPM_RH_NULL: %v", err)
	}
	if len(r.Validation.Digest.Buffer) != 0 || r.Validation.Hierarchy != tpm2.TPMRHNull {
		t.Fatalf("null-hierarchy ticket %+v", r.Validation)
	}
}

func digestLen(alg tpm2.TPMAlgID) int {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return 20
	case tpm2.TPMAlgSHA256:
		return 32
	case tpm2.TPMAlgSHA384:
		return 48
	case tpm2.TPMAlgSHA512:
		return 64
	}
	return 0
}

func TestReadPublicUnknownHandles(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	// An empty transient slot is TPM_RC_REFERENCE_H0.
	if _, err := (tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(0x80000000)}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("ReadPublic of an empty transient slot: %v, want TPM_RC_REFERENCE_H0", err)
	}
	// A handle outside the transient range is TPM_RC_HANDLE.
	if _, err := (tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(0x40000001)}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("ReadPublic of a hierarchy handle: %v, want TPM_RC_HANDLE", err)
	}
	if _, err := (tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(0x02000000)}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("ReadPublic of a session handle: %v, want TPM_RC_HANDLE", err)
	}
}

func TestStartAuthSessionRejections(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	// HMAC sessions are a non-goal: the brief fixes TPM_RC_VALUE for the type.
	if _, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEHMAC, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("HMAC session: %v, want TPM_RC_VALUE", err)
	}
	// A non-NULL symmetric algorithm is refused.
	if _, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgAES,
			KeyBits: tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(128)),
			Mode:    tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB)},
		AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("non-NULL symmetric: %v, want TPM_RC_VALUE", err)
	}
	// A short caller nonce is refused.
	if _, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 8)},
		SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCNonce) {
		t.Fatalf("short nonce: %v, want TPM_RC_NONCE", err)
	}
	// A trial session reports its digest and accepts policy commands.
	r, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSETrial, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("trial session: %v", err)
	}
	if _, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: r.SessionHandle}).Execute(tr); err != nil {
		t.Fatalf("PolicySecret on a trial session: %v", err)
	}
	pd, err := (tpm2.PolicyGetDigest{PolicySession: r.SessionHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	if !bytes.Equal(pd.PolicyDigest.Buffer, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
		t.Fatal("the trial digest is not the EK auth policy")
	}
	// PolicyGetDigest on an unknown session is TPM_RC_HANDLE.
	if _, err := (tpm2.PolicyGetDigest{PolicySession: tpm2.TPMHandle(0x0300007f)}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("PolicyGetDigest on an unknown session: %v, want TPM_RC_HANDLE", err)
	}
}

func TestPCRSelectionAcrossBanks(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	// Select two banks at once; every requested bank is answered.
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA1, PCRSelect: []byte{0x01, 0x00, 0x00}},
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x02, 0x00, 0x00}},
	}}
	r, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(tr)
	if err != nil {
		t.Fatalf("PCR_Read: %v", err)
	}
	if len(r.PCRSelectionOut.PCRSelections) != 2 || len(r.PCRValues.Digests) != 2 {
		t.Fatalf("selection out %d, digests %d", len(r.PCRSelectionOut.PCRSelections), len(r.PCRValues.Digests))
	}
	if len(r.PCRValues.Digests[0].Buffer) != 20 || len(r.PCRValues.Digests[1].Buffer) != 32 {
		t.Fatal("the digests do not match their banks")
	}
	// A Quote over two banks digests both selections with the scheme hash.
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	q, err := (tpm2.Quote{
		SignHandle: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:  sel,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](tpm2.Marshal(q.Quoted)[2:])
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	qi, err := at.Attested.Quote()
	if err != nil {
		t.Fatalf("quote info: %v", err)
	}
	if len(qi.PCRSelect.PCRSelections) != 2 {
		t.Fatalf("the quote reported %d selections", len(qi.PCRSelect.PCRSelections))
	}
	if len(qi.PCRDigest.Buffer) != 32 {
		t.Fatalf("the PCR digest is %d bytes, want the scheme hash size", len(qi.PCRDigest.Buffer))
	}
}

// countingRand counts the bytes a TPM draws from its randomness source.
type countingRand struct {
	n int
}

func (r *countingRand) Read(p []byte) (int, error) {
	r.n += len(p)
	for i := range p {
		p[i] = byte(r.n + i)
	}
	return len(p), nil
}

// failingRand fails after n bytes.
type failingRand struct{ left int }

func (r *failingRand) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, errors.New("randomness source exhausted")
	}
	if len(p) > r.left {
		n := copy(p, make([]byte, r.left))
		r.left = 0
		return n, errors.New("randomness source exhausted")
	}
	r.left -= len(p)
	return len(p), nil
}

// primaryName creates a primary of the given template under the given handle
// and returns its name.
func primaryName(t *testing.T, s *tpmsim.TPM, hier tpm2.TPMHandle, tmpl tpm2.TPMTPublic) string {
	t.Helper()
	tr := s.Transport()
	r := createPrimary(t, tr, hier, tmpl)
	if _, err := (tpm2.FlushContext{FlushHandle: r.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext: %v", err)
	}
	return string(r.Name.Buffer)
}

// TestNullHierarchyPrimary checks that TPM_RH_NULL is a usable primary handle
// and that its key is drawn from the null seed, which every clear start renews.
func TestNullHierarchyPrimary(t *testing.T) {
	s := newTPM(t, tpmsim.WithSeed([]byte("null-hierarchy")))

	// The reference accepts a primary under the null hierarchy.
	first := primaryName(t, s, tpm2.TPMRHNull, tpm2.ECCSRKTemplate)
	// The same template under the same seed in one start is the same key.
	if again := primaryName(t, s, tpm2.TPMRHNull, tpm2.ECCSRKTemplate); again != first {
		t.Fatal("the same template gave two different keys inside one start")
	}
	// Owner and endorsement primaries are stable across starts; the null one is
	// not, because Startup(CLEAR) draws a fresh null seed.
	owner := primaryName(t, s, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	endorsement := primaryName(t, s, tpm2.TPMRHEndorsement, tpm2.ECCSRKTemplate)

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := primaryName(t, s, tpm2.TPMRHNull, tpm2.ECCSRKTemplate); got == first {
		t.Fatal("Reset did not renew the null seed")
	}
	if got := primaryName(t, s, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate); got != owner {
		t.Fatal("Reset changed the owner primary")
	}
	if got := primaryName(t, s, tpm2.TPMRHEndorsement, tpm2.ECCSRKTemplate); got != endorsement {
		t.Fatal("Reset changed the endorsement primary")
	}

	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	afterRestart := primaryName(t, s, tpm2.TPMRHNull, tpm2.ECCSRKTemplate)
	if afterRestart == first {
		t.Fatal("Restart did not renew the null seed")
	}
	// A reopen is a start too.
	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re, err := tpmsim.Open(tpmsim.WithSeed([]byte("null-hierarchy")), tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re.Close()
	if got := primaryName(t, re, tpm2.TPMRHNull, tpm2.ECCSRKTemplate); got == afterRestart {
		t.Fatal("reopen did not renew the null seed")
	}
	if got := primaryName(t, re, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate); got != owner {
		t.Fatal("reopen changed the owner primary")
	}
	// The null seed is not part of the image, so two reopens of the same image
	// still differ.
	re2, err := tpmsim.Open(tpmsim.WithSeed([]byte("null-hierarchy")), tpmsim.WithState(img))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer re2.Close()
	if primaryName(t, re, tpm2.TPMRHNull, tpm2.ECCSRKTemplate) == primaryName(t, re2, tpm2.TPMRHNull, tpm2.ECCSRKTemplate) {
		t.Fatal("the null seed appears to be shared between two reopens of one image")
	}
}

// TestStartDrawsRandomness checks that each start consumes randomness and that a
// failing source is reported rather than ignored.
func TestStartDrawsRandomness(t *testing.T) {
	r := &countingRand{}
	s := tpmsimtest.New(t, tpmsim.WithSeed([]byte("randomness")), tpmsim.WithRand(r))
	afterOpen := r.n
	if afterOpen == 0 {
		t.Fatal("manufacture drew no randomness")
	}
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if r.n == afterOpen {
		t.Fatal("Reset drew no randomness")
	}
	before := r.n
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if r.n == before {
		t.Fatal("Restart drew no randomness")
	}

	// A source that fails during manufacture is reported, and no TPM is
	// returned.
	if _, err := tpmsim.Open(tpmsim.WithRand(&failingRand{})); err == nil {
		t.Fatal("Open ignored a failing randomness source")
	}
	// A source that fails during a later start is reported too.
	f := &failingRand{left: 1 << 20}
	ok := tpmsimtest.New(t, tpmsim.WithSeed([]byte("randomness")), tpmsim.WithRand(f))
	f.left = 0
	if err := ok.Reset(); err == nil {
		t.Fatal("Reset ignored a failing randomness source")
	}
	if err := ok.Restart(); err == nil {
		t.Fatal("Restart ignored a failing randomness source")
	}
}

// TestOpenStateImageErrors pins how Open treats a supplied image.
func TestOpenStateImageErrors(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent.state")

	// Nil State and a missing file both mean "manufacture".
	if _, err := tpmsim.Open(tpmsim.WithStatePath(missing)); err != nil {
		t.Fatalf("a missing state file must manufacture: %v", err)
	}
	// An empty supplied image is invalid: it is present, so it must parse.
	if _, err := tpmsim.Open(tpmsim.WithState([]byte{})); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("an empty image: %v, want ErrState", err)
	}
	// A missing file plus an empty image is invalid for the same reason.
	if _, err := tpmsim.Open(tpmsim.WithStatePath(missing), tpmsim.WithState([]byte{})); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("a missing file with an empty image: %v, want ErrState", err)
	}
	// An existing valid file wins over invalid supplied bytes.
	good := tpmsimtest.New(t, tpmsim.WithStatePath(filepath.Join(dir, "good.state")), tpmsim.WithSeed([]byte("good")))
	want := good.EKPublic(tpmsim.EKRSA2048)
	if err := good.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	re, err := tpmsim.Open(tpmsim.WithStatePath(filepath.Join(dir, "good.state")), tpmsim.WithState([]byte("garbage")))
	if err != nil {
		t.Fatalf("an existing valid file must win over invalid supplied bytes: %v", err)
	}
	defer re.Close()
	if !publicEqual(re.EKPublic(tpmsim.EKRSA2048), want) {
		t.Fatal("the file did not win over the supplied bytes")
	}
	// An existing invalid file is an error, not a silent manufacture.
	bad := filepath.Join(dir, "bad.state")
	if err := os.WriteFile(bad, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tpmsim.Open(tpmsim.WithStatePath(bad)); !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("an invalid existing file: %v, want ErrState", err)
	}
}

// TestCallerSlicesAreCopied checks that mutating an option slice after Open
// cannot change a running TPM.
func TestCallerSlicesAreCopied(t *testing.T) {
	algs := []tpmsim.EKAlg{tpmsim.EKECCP256}
	s := newTPM(t, tpmsim.WithEKAlgs(algs), tpmsim.WithSeed([]byte("ekalgs")))
	if n := len(s.EKFixtures()); n != 2 {
		t.Fatalf("EKFixtures() returned %d entries, want 2", n)
	}
	algs[0] = tpmsim.EKRSA2048
	if n := len(s.EKFixtures()); n != 2 {
		t.Fatalf("after the caller changed its slice, EKFixtures() returned %d entries, want 2", n)
	}
	if s.EKPublic(tpmsim.EKECCP256) == nil {
		t.Fatal("the configured EK changed when the caller's slice did")
	}
	if s.EKPublic(tpmsim.EKRSA2048) != nil {
		t.Fatal("a slice element the caller wrote appeared in the TPM")
	}
	// A slice the caller appends to is also detached.
	grown := append(algs, tpmsim.EKRSA2048)
	if len(grown) != 2 || len(s.EKFixtures()) != 2 {
		t.Fatal("appending to the caller's slice changed the TPM")
	}
}

// TestReturnedEvidenceIsDetached checks that writing to evidence a caller was
// given cannot change what the next call returns.
func TestReturnedEvidenceIsDetached(t *testing.T) {
	s := newTPM(t, tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}), tpmsim.WithSeed([]byte("detach")))

	vs := s.EKFixtures()
	if len(vs) != 2 {
		t.Fatalf("EKFixtures() returned %d entries, want 2", len(vs))
	}
	wrong := append([]byte(nil), vs[1].Certificate...)
	vs[1].Certificate[0] ^= 0xff
	vs[0].Certificate[0] ^= 0xff
	vs[0].Roots[0][0] ^= 0xff

	again := s.EKFixtures()
	if !bytes.Equal(again[1].Certificate, wrong) {
		t.Fatal("writing to EKFixtures()[1].Certificate changed the next call")
	}
	if bytes.Equal(again[0].Certificate, vs[0].Certificate) {
		t.Fatal("the two fixtures share one certificate buffer")
	}
	if !bytes.Equal(again[0].Roots[0], s.EKCA().Cert.Raw) {
		t.Fatal("writing to a fixture root changed the EK CA")
	}
	if !bytes.Equal(again[0].Certificate, s.EKCertificate(tpmsim.EKECCP256)) {
		t.Fatal("writing to a fixture certificate changed the stored certificate")
	}

	// EKCertificate already returns a copy; EKCA must not hand out its chain.
	cert := s.EKCertificate(tpmsim.EKECCP256)
	cert[0] ^= 0xff
	if bytes.Equal(cert, s.EKCertificate(tpmsim.EKECCP256)) {
		t.Fatal("EKCertificate returned a live slice")
	}
	ca := s.EKCA()
	ca.Chain = append(ca.Chain, &x509.Certificate{})
	if len(s.EKCA().Chain) != 0 {
		t.Fatal("EKCA handed out its own chain slice")
	}

	// EKPublic must not hand out the key the TPM signs with.
	pub := s.EKPublic(tpmsim.EKRSA2048)
	if pub != nil {
		if r, ok := pub.(*rsa.PublicKey); ok {
			r.N = big.NewInt(1)
			after := s.EKPublic(tpmsim.EKRSA2048).(*rsa.PublicKey)
			if after.N.Cmp(big.NewInt(1)) == 0 {
				t.Fatal("EKPublic returned the live key")
			}
		}
	}
	// The ECC key is checked the same way. Writing to the raw coordinate is
	// deprecated for production code but is exactly what proves the copy is
	// deep, so the warning is suppressed here and nowhere else.
	ec := s.EKPublic(tpmsim.EKECCP256)
	if e, ok := ec.(*ecdsa.PublicKey); ok {
		//lint:ignore SA1019 this test deliberately mutates the returned key
		e.X = big.NewInt(1)
		after := s.EKPublic(tpmsim.EKECCP256).(*ecdsa.PublicKey)
		//lint:ignore SA1019 this test deliberately reads the returned key
		if after.X.Cmp(big.NewInt(1)) == 0 {
			t.Fatal("EKPublic returned the live ECC key")
		}
	}
	// And the two calls never return the same pointer.
	if s.EKPublic(tpmsim.EKECCP256) == s.EKPublic(tpmsim.EKECCP256) {
		t.Fatal("EKPublic returned the same key twice")
	}
}

// policySecretDigestOf recomputes the TPM2_PolicySecret policy digest for a
// hash algorithm, independently of the package.
func policySecretDigestOf(alg crypto.Hash, size int, authName []byte) []byte {
	state := make([]byte, size)
	h := alg.New()
	h.Write(state)
	h.Write([]byte{0, 0, 0x01, 0x51}) // TPM_CC_PolicySecret
	h.Write(authName)
	state = h.Sum(nil)
	h = alg.New()
	h.Write(state)
	return h.Sum(nil)
}

// TestPolicySessionHashes checks that a policy session uses the hash algorithm
// it was created with, all the way through PolicySecret and PolicyGetDigest.
func TestPolicySessionHashes(t *testing.T) {
	s := newTPM(t)
	tr := s.Transport()
	for _, tc := range []struct {
		alg  tpm2.TPMAlgID
		hash crypto.Hash
		size int
	}{
		{tpm2.TPMAlgSHA256, crypto.SHA256, 32},
		{tpm2.TPMAlgSHA384, crypto.SHA384, 48},
		{tpm2.TPMAlgSHA512, crypto.SHA512, 64},
	} {
		sess, err := (tpm2.StartAuthSession{
			TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
			NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
			SessionType: tpm2.TPMSEPolicy,
			Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
			AuthHash:    tc.alg,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("%v: StartAuthSession: %v", tc.alg, err)
		}
		// The initial digest is the hash size, all zero.
		pd, err := (tpm2.PolicyGetDigest{PolicySession: sess.SessionHandle}).Execute(tr)
		if err != nil {
			t.Fatalf("%v: PolicyGetDigest: %v", tc.alg, err)
		}
		if len(pd.PolicyDigest.Buffer) != tc.size {
			t.Fatalf("%v: the initial digest is %d bytes, want %d", tc.alg, len(pd.PolicyDigest.Buffer), tc.size)
		}
		if _, err := (tpm2.PolicySecret{
			AuthHandle: tpm2.TPMRHEndorsement, PolicySession: sess.SessionHandle,
		}).Execute(tr); err != nil {
			t.Fatalf("%v: PolicySecret: %v", tc.alg, err)
		}
		pd, err = (tpm2.PolicyGetDigest{PolicySession: sess.SessionHandle}).Execute(tr)
		if err != nil {
			t.Fatalf("%v: PolicyGetDigest: %v", tc.alg, err)
		}
		if len(pd.PolicyDigest.Buffer) != tc.size {
			t.Fatalf("%v: the digest is %d bytes, want %d", tc.alg, len(pd.PolicyDigest.Buffer), tc.size)
		}
		want := policySecretDigestOf(tc.hash, tc.size, []byte{0x40, 0, 0, 0x0b})
		if !bytes.Equal(pd.PolicyDigest.Buffer, want) {
			t.Fatalf("%v: the digest is %x, want %x", tc.alg, pd.PolicyDigest.Buffer, want)
		}
		// The SHA-256 digest is the EK auth policy, which is what the EK
		// certificate names.
		if tc.alg == tpm2.TPMAlgSHA256 && !bytes.Equal(pd.PolicyDigest.Buffer, tpm2.RSAEKTemplate.AuthPolicy.Buffer) {
			t.Fatal("the SHA-256 policy digest is not the EK auth policy")
		}
	}
	// A hash algorithm this TPM does not implement is refused at session
	// creation rather than defaulted.
	if _, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEPolicy, Symmetric: tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash: tpm2.TPMAlgSHA3256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCHash) {
		t.Fatalf("an unimplemented session hash: %v, want TPM_RC_HASH", err)
	}
}
