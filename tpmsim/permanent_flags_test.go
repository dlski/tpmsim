package tpmsim

import (
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	permanentFlagsOwnerAuth       = 0x001
	permanentFlagsEndorsementAuth = 0x002
	permanentFlagsLockoutAuth     = 0x004
	permanentFlagsDisableClear    = 0x100
	permanentFlagsInLockout       = 0x200
	permanentFlagsMask            = 0x307
	permanentFlagsReserved        = 0x0f8 // TPMA_PERMANENT bits 3-7
)

func permanentFlagsOpen(t *testing.T) *TPM {
	t.Helper()
	fixed := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s, err := openWithProfile(
		DefaultProfile().WithPlatformCommands(), true, 0,
		WithSeed([]byte("permanent-flags")),
		WithClock(func() time.Time { return fixed }),
	)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func permanentFlagsProperty(t *testing.T, tr transport.TPM) uint32 {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTPermanent),
		PropertyCount: 1,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(TPM_PT_PERMANENT): %v", err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatalf("decode TPM_PT_PERMANENT: %v", err)
	}
	if len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != tpm2.TPMPTPermanent {
		t.Fatalf("TPM_PT_PERMANENT response = %+v", props.TPMProperty)
	}
	return props.TPMProperty[0].Value
}

func permanentFlagsCheck(t *testing.T, s *TPM, stage string, want uint32) {
	t.Helper()
	got := permanentFlagsProperty(t, s.Transport())
	if extra := got & permanentFlagsReserved; extra != 0 {
		t.Fatalf("%s: reserved TPMA_PERMANENT bits 3-7 set: %#x (full %#x)", stage, extra, got)
	}
	if masked := got & permanentFlagsMask; masked != want {
		t.Fatalf("%s: TPM_PT_PERMANENT masked = %#x (full %#x), want %#x", stage, masked, got, want)
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("%s: Snapshot: %v", stage, err)
	}
	if wire := got&permanentFlagsDisableClear != 0; snap.Persistent.ClearDisabled != wire {
		t.Fatalf("%s: inspection ClearDisabled=%v, wire=%v (full %#x)", stage, snap.Persistent.ClearDisabled, wire, got)
	}
	if wire := got&permanentFlagsInLockout != 0; snap.Persistent.Lockout.InLockout != wire {
		t.Fatalf("%s: inspection InLockout=%v, wire=%v (full %#x)", stage, snap.Persistent.Lockout.InLockout, wire, got)
	}
}

// Exercise each sparse bit independently. The reference test also reaches
// lockout through a failed authorization and checks administrative recovery.
func TestPermanentFlags(t *testing.T) {
	s := permanentFlagsOpen(t)
	permanentFlagsCheck(t, s, "initial", 0)
	var want uint32
	for _, tc := range []struct {
		handle tpm2.TPMHandle
		bit    uint32
	}{
		{tpm2.TPMRHOwner, permanentFlagsOwnerAuth},
		{tpm2.TPMRHEndorsement, permanentFlagsEndorsementAuth},
		{tpm2.TPMRHLockout, permanentFlagsLockoutAuth},
	} {
		if err := hierarchyTestChangeAuth(s, tc.handle, nil, []byte("synthetic")); err != nil {
			t.Fatal(err)
		}
		want |= tc.bit
		permanentFlagsCheck(t, s, "hierarchy credential changed", want)
	}
	clearControl := func(disable byte) {
		t.Helper()
		if rc := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHPlatform, nil, []byte{disable}); rc != 0 {
			t.Fatal(rc)
		}
	}
	setThreshold := func(tries uint32) {
		t.Helper()
		if rc := daParametersSet(t, s, []byte("synthetic"), tries, 600, 900); rc != 0 {
			t.Fatal(rc)
		}
	}
	clearControl(1)
	permanentFlagsCheck(t, s, "clear disabled", want|permanentFlagsDisableClear)
	setThreshold(0)
	permanentFlagsCheck(t, s, "both", want|permanentFlagsDisableClear|permanentFlagsInLockout)
	clearControl(0)
	permanentFlagsCheck(t, s, "lockout alone", want|permanentFlagsInLockout)
	setThreshold(2)
	permanentFlagsCheck(t, s, "restored", want)
}
