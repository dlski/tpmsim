package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	variableNVInventoryOrdinary = tpm2.TPMHandle(0x01500031)
	variableNVInventoryCounter  = tpm2.TPMHandle(0x01500032)
)

func variableNVInventoryOpen(t *testing.T) *TPM {
	t.Helper()
	fixed := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s, err := openWithProfile(
		DefaultProfile().WithPlatformCommands(), true, 0,
		WithSeed([]byte("variable-nv-inventory")),
		WithClock(func() time.Time { return fixed }),
	)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func variableNVInventoryProperty(t *testing.T, tr transport.TPM, id tpm2.TPMPT) uint32 {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(id),
		PropertyCount: 1,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(%#x): %v", uint32(id), err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatalf("decode property %#x: %v", uint32(id), err)
	}
	if len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != id {
		t.Fatalf("property %#x response = %+v", uint32(id), props.TPMProperty)
	}
	return props.TPMProperty[0].Value
}

func variableNVInventorySnapshot(t *testing.T, s *TPM) (total, counters int, indices map[uint32]bool) {
	t.Helper()
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	indices = make(map[uint32]bool, len(snap.Persistent.NV))
	for _, n := range snap.Persistent.NV {
		total++
		indices[n.Index] = true
		if tpm2.TPMNT(n.Kind) == tpm2.TPMNTCounter {
			counters++
		}
	}
	return total, counters, indices
}

func variableNVInventoryNamed(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle) tpm2.NamedHandle {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(%#x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func variableNVInventoryHandles(t *testing.T, tr transport.TPM) []tpm2.TPMHandle {
	t.Helper()
	var out []tpm2.TPMHandle
	start := uint32(tpm2.TPMHTNVIndex) << 24
	for page := 0; ; page++ {
		if page > 256 {
			t.Fatal("NV handle pagination did not terminate")
		}
		rsp, err := (tpm2.GetCapability{
			Capability:    tpm2.TPMCapHandles,
			Property:      start,
			PropertyCount: 1,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("GetCapability handles(%#x): %v", start, err)
		}
		list, err := rsp.CapabilityData.Data.Handles()
		if err != nil {
			t.Fatalf("decode handles: %v", err)
		}
		if len(list.Handle) == 0 {
			if rsp.MoreData {
				t.Fatalf("handles page %d empty with MoreData set", page)
			}
			break
		}
		for _, h := range list.Handle {
			out = append(out, h)
			start = uint32(h) + 1
		}
		if !rsp.MoreData {
			break
		}
	}
	return out
}

func TestVariableNVInventory(t *testing.T) {
	s := variableNVInventoryOpen(t)
	tr := s.Transport()

	baseTotal := variableNVInventoryProperty(t, tr, tpm2.TPMPTHRNVIndex)
	baseCounters := variableNVInventoryProperty(t, tr, tpm2.TPMPTNVCounters)
	baseCapacity := variableNVInventoryProperty(t, tr, tpm2.TPMPTNVCountersAvail)

	invTotal, invCounters, baselineIndices := variableNVInventorySnapshot(t, s)
	if int(baseTotal) != invTotal || int(baseCounters) != invCounters {
		t.Fatalf("baseline wire=(%d,%d), inventory=(%d,%d)", baseTotal, baseCounters, invTotal, invCounters)
	}
	for _, idx := range []tpm2.TPMHandle{EKRSA2048.nvIndex(), EKECCP256.nvIndex()} {
		if !baselineIndices[uint32(idx)] {
			t.Fatalf("baseline inventory missing manufactured EK certificate index %#x", uint32(idx))
		}
	}

	check := func(stage string, wantTotal, wantCounters int) {
		t.Helper()
		total := variableNVInventoryProperty(t, tr, tpm2.TPMPTHRNVIndex)
		counters := variableNVInventoryProperty(t, tr, tpm2.TPMPTNVCounters)
		if got := int(total) - int(baseTotal); got != wantTotal {
			t.Fatalf("%s: HR_NV_INDEX delta = %d, want %d (base %d, got %d)", stage, got, wantTotal, baseTotal, total)
		}
		if got := int(counters) - int(baseCounters); got != wantCounters {
			t.Fatalf("%s: NV_COUNTERS delta = %d, want %d (base %d, got %d)", stage, got, wantCounters, baseCounters, counters)
		}
		invTotal, invCounters, _ := variableNVInventorySnapshot(t, s)
		if int(total) != invTotal || int(counters) != invCounters {
			t.Fatalf("%s: wire=(%d,%d), inventory=(%d,%d)", stage, total, counters, invTotal, invCounters)
		}
		if got := variableNVInventoryProperty(t, tr, tpm2.TPMPTNVCountersAvail); got != baseCapacity {
			t.Fatalf("%s: NV_COUNTERS_AVAIL changed from %d to %d", stage, baseCapacity, got)
		}
	}

	ordinaryAttrs := tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true,
	}
	counterAttrs := tpm2.TPMANV{
		NT:        tpm2.TPMNTCounter,
		OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true,
	}
	ordinaryPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(variableNVInventoryOrdinary),
		NameAlg: tpm2.TPMAlgSHA256, Attributes: ordinaryAttrs, DataSize: 4,
	}
	counterPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(variableNVInventoryCounter),
		NameAlg: tpm2.TPMAlgSHA256, Attributes: counterAttrs, DataSize: 8,
	}
	define := func(pub tpm2.TPMSNVPublic) error {
		_, err := (tpm2.NVDefineSpace{
			AuthHandle: tpm2.TPMRHOwner,
			PublicInfo: tpm2.New2B(pub),
		}).Execute(tr)
		return err
	}

	check("baseline", 0, 0)
	if err := define(ordinaryPub); err != nil {
		t.Fatalf("define ordinary: %v", err)
	}
	check("define ordinary", 1, 0)
	if err := define(ordinaryPub); !errors.Is(err, tpm2.TPMRCNVDefined) {
		t.Fatalf("duplicate definition: %v, want TPM_RC_NV_DEFINED", err)
	}
	check("refused duplicate", 1, 0)
	if err := define(counterPub); err != nil {
		t.Fatalf("define counter: %v", err)
	}
	check("define counter", 2, 1)

	handles := variableNVInventoryHandles(t, tr)
	if len(handles) != int(baseTotal)+2 {
		t.Fatalf("enumerated NV handles = %d, want %d", len(handles), int(baseTotal)+2)
	}
	seen := make(map[tpm2.TPMHandle]bool, len(handles))
	for i, h := range handles {
		if i > 0 && h <= handles[i-1] {
			t.Fatalf("NV handles not strictly ascending: %#x after %#x", uint32(h), uint32(handles[i-1]))
		}
		seen[h] = true
	}
	for _, idx := range []tpm2.TPMHandle{variableNVInventoryOrdinary, variableNVInventoryCounter} {
		if !seen[idx] {
			t.Fatalf("enumerated NV handles missing %#x", uint32(idx))
		}
	}

	named := variableNVInventoryNamed(t, tr, variableNVInventoryCounter)
	if _, err := (tpm2.NVIncrement{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Increment: %v", err)
	}
	check("increment", 2, 1)
	read, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    variableNVInventoryNamed(t, tr, variableNVInventoryCounter),
		Size:       8,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read counter: %v", err)
	}
	if want := []byte{0, 0, 0, 0, 0, 0, 0, 1}; !bytes.Equal(read.Data.Buffer, want) {
		t.Fatalf("counter after increment = %x, want %x", read.Data.Buffer, want)
	}

	// Disabling a hierarchy changes access, leaving the inventory intact.
	control := func(auth, enable tpm2.TPMHandle, state byte) {
		t.Helper()
		params := binary.BigEndian.AppendUint32(nil, uint32(enable))
		params = append(params, state)
		if rc := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, auth, nil, params); rc != 0 {
			t.Fatalf("HierarchyControl(%#x, %#x, %d) rc=%#x", uint32(auth), uint32(enable), state, uint32(rc))
		}
	}
	control(tpm2.TPMRHOwner, tpm2.TPMRHOwner, 0)
	check("owner disabled", 2, 1)
	if got := variableNVInventoryHandles(t, tr); !slices.Equal(got, handles) {
		t.Fatalf("NV handles while disabled = %x, want %x", got, handles)
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: variableNVInventoryOrdinary}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("NV_ReadPublic while disabled: %v, want HANDLE", err)
	}
	control(tpm2.TPMRHPlatform, tpm2.TPMRHOwner, 1)
	if got := variableNVInventoryHandles(t, tr); !slices.Equal(got, handles) {
		t.Fatalf("NV handles after re-enabling owner = %x, want %x", got, handles)
	}

	if _, err := (tpm2.NVUndefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    variableNVInventoryNamed(t, tr, variableNVInventoryCounter),
	}).Execute(tr); err != nil {
		t.Fatalf("delete counter: %v", err)
	}
	check("delete counter", 1, 0)
	if _, err := (tpm2.NVUndefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    variableNVInventoryNamed(t, tr, variableNVInventoryOrdinary),
	}).Execute(tr); err != nil {
		t.Fatalf("delete ordinary: %v", err)
	}
	check("delete ordinary", 0, 0)
}
