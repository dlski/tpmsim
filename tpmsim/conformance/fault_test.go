package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// faultHarness is a TPM with a getCapability helper and a fixed seed.
func faultHarness(t *testing.T) *tpmsim.TPM {
	t.Helper()
	return newTPM(t, tpmsim.WithSeed([]byte("faults")))
}

func getCapability(t *testing.T, s *tpmsim.TPM) error {
	t.Helper()
	_, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}).Execute(s.Transport())
	return err
}

// TestFaultDefaultsOff proves every fault kind is inert until injected.
func TestFaultDefaultsOff(t *testing.T) {
	s := faultHarness(t)
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability with no faults: %v", err)
	}
	if n := len(s.Events()); n != 0 {
		t.Fatalf("event log has %d entries with no faults injected", n)
	}
	// A fault whose Match never returns true never fires.
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Match: func(tpmsim.Request) bool { return false }})
	defer remove()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability with a non-matching fault: %v", err)
	}
	if n := len(s.Events()); n != 0 {
		t.Fatalf("a non-matching fault logged %d events", n)
	}
}

// TestFaultRetry checks an answering fault and its Times budget.
func TestFaultRetry(t *testing.T) {
	s := faultHarness(t)
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 2})
	defer remove()
	for i := 0; i < 2; i++ {
		if err := getCapability(t, s); !errors.Is(err, tpm2.TPMRCRetry) {
			t.Fatalf("attempt %d: %v, want TPM_RC_RETRY", i+1, err)
		}
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("after Times is spent: %v, want success", err)
	}
	ev := s.Events()
	if len(ev) != 2 {
		t.Fatalf("logged %d events, want 2", len(ev))
	}
	for _, e := range ev {
		if e.Kind != tpmsim.FaultRetry {
			t.Errorf("event kind %q", e.Kind)
		}
		if e.Detail["command"] != "TPM2_GetCapability" || e.Detail["seq"] == "" {
			t.Errorf("event detail %v", e.Detail)
		}
		if e.Detail["rc"] != "922" {
			t.Errorf("event rc %q, want 922", e.Detail["rc"])
		}
	}
	// remove is idempotent and the fault stays removed.
	remove()
	remove()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("after remove: %v", err)
	}
}

// TestFaultLockout checks the lockout fault only answers DA-protected entities.
func TestFaultLockout(t *testing.T) {
	s := faultHarness(t)
	tr := s.Transport()
	key := createPrimary(t, tr, tpm2.TPMRHOwner, signTemplate(tpm2.TPMAlgECC))
	named := tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name}
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultLockout})
	defer remove()
	// Sign authorizes a DA-protected object: it is answered with LOCKOUT.
	_, err := (tpm2.Sign{KeyHandle: named, Digest: tpm2.TPM2BDigest{Buffer: make([]byte, 32)}}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("Sign under FaultLockout: %v, want TPM_RC_LOCKOUT", err)
	}
	// GetCapability authorizes nothing: it is untouched.
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability under FaultLockout: %v", err)
	}
	if got := len(s.Events()); got != 1 {
		t.Fatalf("logged %d events, want 1", got)
	}
	if e := s.Events()[0]; e.Detail["rc"] != "921" || e.Detail["command"] != "TPM2_Sign" {
		t.Fatalf("event %+v", e)
	}
}

// checkNVFault drives one NV fault: it must answer NV commands and leave every
// other command alone.
func checkNVFault(t *testing.T, kind string, want tpm2.TPMRC, rc string) {
	t.Helper()
	s := faultHarness(t)
	remove := s.Inject(tpmsim.Fault{Kind: kind})
	defer remove()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("%s: a non-NV command was affected: %v", kind, err)
	}
	_, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(0x01500020)}).Execute(s.Transport())
	if !errors.Is(err, want) {
		t.Fatalf("%s: NV command: %v, want %v", kind, err, want)
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != kind || ev[0].Detail["rc"] != rc {
		t.Fatalf("%s: events %+v", kind, ev)
	}
	if ev[0].Detail["command"] != "TPM2_NV_ReadPublic" {
		t.Fatalf("%s: event command %q", kind, ev[0].Detail["command"])
	}
}

// TestFaultNVUnavailable checks that NV commands answer TPM_RC_NV_UNAVAILABLE.
func TestFaultNVUnavailable(t *testing.T) {
	checkNVFault(t, tpmsim.FaultNVUnavailable, tpm2.TPMRCNVUnavailable, "923")
}

// TestFaultNVRate checks that NV commands answer TPM_RC_NV_RATE.
func TestFaultNVRate(t *testing.T) {
	checkNVFault(t, tpmsim.FaultNVRate, tpm2.TPMRCNVRate, "920")
}

// TestFaultObjectMemory checks the fault is limited to object creation.
func TestFaultObjectMemory(t *testing.T) {
	s := faultHarness(t)
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultObjectMemory})
	defer remove()
	_, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(tpm2.RSAEKTemplate)}).Execute(s.Transport())
	if !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("CreatePrimary: %v, want TPM_RC_OBJECT_MEMORY", err)
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	if e := s.Events()[0]; e.Detail["rc"] != "902" {
		t.Fatalf("event %+v", e)
	}
}

// TestFaultOrder checks that modifiers apply as they fire and that an answering
// fault stops later faults without spending them.
func TestFaultOrder(t *testing.T) {
	now := time.Date(2033, 3, 3, 3, 3, 3, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("order")))
	before := clockState(t, s).Clock

	onlyCapability := func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCGetCapability }
	rj := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockJump, Delay: 750 * time.Millisecond, Match: onlyCapability})
	defer rj()
	rr := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1, Match: onlyCapability})
	defer rr()
	rs := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultSlow, Delay: 5 * time.Millisecond, Times: 1, Match: onlyCapability})
	defer rs()

	if err := getCapability(t, s); !errors.Is(err, tpm2.TPMRCRetry) {
		t.Fatalf("GetCapability: %v, want TPM_RC_RETRY", err)
	}
	ev := s.Events()
	if len(ev) != 2 {
		t.Fatalf("logged %d events (%+v), want the jump and the retry", len(ev), ev)
	}
	if ev[0].Kind != tpmsim.FaultClockJump || ev[1].Kind != tpmsim.FaultRetry {
		t.Fatalf("event order %q, %q", ev[0].Kind, ev[1].Kind)
	}
	if ev[0].Detail["clock_after"] == "" || ev[0].Detail["clock_before"] != itoa(before) {
		t.Fatalf("jump event detail %v, before=%d", ev[0].Detail, before)
	}
	// The jump was applied even though the retry answered.
	if got := clockState(t, s).Clock; got != before+750 {
		t.Fatalf("clock %d, want %d: the jump must be applied before the answer", got, before+750)
	}
	// The retry is spent and the slow fault was never reached, so it is still
	// armed: the next command is delayed once and then succeeds.
	start := time.Now()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("second GetCapability: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
		t.Fatalf("slow fault did not delay: %v", elapsed)
	}
	found := false
	for _, e := range s.Events() {
		if e.Kind == tpmsim.FaultSlow && e.Detail["delay_ms"] == "5" {
			found = true
		}
	}
	if !found {
		t.Fatal("no FaultSlow event with delay_ms=5")
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("third GetCapability: %v", err)
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// TestFaultUnexpectedReset checks the reset fault drops transient state and is
// observable as TPM_RC_REFERENCE_H0 on the old handle.
func TestFaultUnexpectedReset(t *testing.T) {
	s := faultHarness(t)
	tr := s.Transport()
	key := createPrimary(t, tr, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
	before := clockState(t, s)
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultUnexpectedReset, Times: 1})
	defer remove()
	// The next command performs an orderly reset first, then runs.
	if _, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, Property: 0, PropertyCount: 1}).Execute(tr); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	_, err := (tpm2.ReadPublic{ObjectHandle: key.ObjectHandle}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("ReadPublic after an unexpected reset: %v, want TPM_RC_REFERENCE_H0", err)
	}
	after := clockState(t, s)
	if after.ResetCount != before.ResetCount+1 || after.RestartCount != 0 || !after.Safe {
		t.Fatalf("after the fault: %+v, want reset %d, restart 0, safe", after, before.ResetCount+1)
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != tpmsim.FaultUnexpectedReset {
		t.Fatalf("events %+v", ev)
	}
	if ev[0].Detail["clock_before"] == "" || ev[0].Detail["clock_after"] == "" {
		t.Fatalf("event detail %+v", ev[0].Detail)
	}
}

// TestFaultClockJump checks the clock moves forward by the fault's Delay.
func TestFaultClockJump(t *testing.T) {
	now := time.Date(2034, 4, 4, 4, 4, 4, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("clockjump")))
	now = now.Add(2 * time.Second)
	base := clockState(t, s).Clock

	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockJump, Delay: time.Second, Times: 1})
	defer remove()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	if got := clockState(t, s).Clock; got != base+1000 {
		t.Fatalf("after a jump: %d, want %d", got, base+1000)
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != tpmsim.FaultClockJump {
		t.Fatalf("events %+v", ev)
	}
	if ev[0].Detail["clock_before"] != itoa(base) || ev[0].Detail["clock_after"] != itoa(base+1000) {
		t.Fatalf("event detail %+v", ev[0].Detail)
	}
	// The clock stays jumped: the fault is not undone.
	if got := clockState(t, s).Clock; got != base+1000 {
		t.Fatalf("after the fault was spent: %d, want %d", got, base+1000)
	}
}

// TestFaultClockRollback checks the clock moves back and the TPM becomes unsafe.
func TestFaultClockRollback(t *testing.T) {
	now := time.Date(2034, 4, 4, 4, 4, 4, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("clockrollback")))
	now = now.Add(2 * time.Second)
	base := clockState(t, s).Clock

	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockRollback, Delay: 500 * time.Millisecond, Times: 1})
	defer remove()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	cs := clockState(t, s)
	if cs.Clock != base-500 {
		t.Fatalf("after a rollback: %d, want %d", cs.Clock, base-500)
	}
	if cs.Safe {
		t.Fatal("a clock rollback must clear the safe flag")
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != tpmsim.FaultClockRollback {
		t.Fatalf("events %+v", ev)
	}
	if ev[0].Detail["clock_before"] != itoa(base) || ev[0].Detail["clock_after"] != itoa(base-500) {
		t.Fatalf("event detail %+v", ev[0].Detail)
	}
	// A rollback past zero floors the clock at zero rather than wrapping.
	now = now.Add(-time.Hour)
	rb := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockRollback, Delay: time.Hour, Times: 1})
	defer rb()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	if got := clockState(t, s).Clock; got != 0 {
		t.Fatalf("after a rollback past zero: %d, want 0", got)
	}
}

// TestFaultSlow checks the slow fault delays the response once.
func TestFaultSlow(t *testing.T) {
	s := faultHarness(t)
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultSlow, Delay: 20 * time.Millisecond, Times: 1})
	defer remove()
	start := time.Now()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("the slow fault delayed only %v", elapsed)
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != tpmsim.FaultSlow || ev[0].Detail["delay_ms"] != "20" {
		t.Fatalf("events %+v", ev)
	}
	// The fault is spent, so the next command is not delayed.
	start = time.Now()
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 20*time.Millisecond {
		t.Fatalf("the spent slow fault still delayed by %v", elapsed)
	}
}

// TestFaultTimes checks the Times budget for an answering and a modifying fault.
func TestFaultTimes(t *testing.T) {
	s := faultHarness(t)
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultSlow, Delay: time.Millisecond, Times: 3})
	defer remove()
	for i := 0; i < 3; i++ {
		if err := getCapability(t, s); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	if got := len(s.Events()); got != 3 {
		t.Fatalf("a Times=3 fault logged %d events, want 3", got)
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("after the budget: %v", err)
	}
	if got := len(s.Events()); got != 3 {
		t.Fatalf("the spent fault logged another event: %d", got)
	}
	// Times=0 means every match.
	remove2 := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry})
	defer remove2()
	for i := 0; i < 5; i++ {
		if err := getCapability(t, s); !errors.Is(err, tpm2.TPMRCRetry) {
			t.Fatalf("call %d: %v, want TPM_RC_RETRY", i+1, err)
		}
	}
	if got := len(s.Events()); got != 8 {
		t.Fatalf("logged %d events, want 8", got)
	}
}

// TestFaultWrongEKCert checks the substitute certificate is served by both NV
// commands, is stable across chunks, and leaves the stored NV unchanged.
func TestFaultWrongEKCert(t *testing.T) {
	s := faultHarness(t)
	tr := s.Transport()
	idx := algNV(tpmsim.EKECCP256)
	original := s.EKCertificate(tpmsim.EKECCP256)

	before, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	beforePub, _ := before.NVPublic.Contents()

	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultWrongEKCert})
	defer remove()

	// NV_ReadPublic must describe the substitute, not the stored certificate.
	after, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic under the fault: %v", err)
	}
	afterPub, _ := after.NVPublic.Contents()
	wantName := append([]byte{0, 0x0b}, digestOf(t, afterPub)...)
	if !bytes.Equal(after.NVName.Buffer, wantName) {
		t.Fatal("the NV name does not describe the served public area")
	}

	// Read the whole certificate in chunks; every chunk must come from the
	// same substitute.
	var got []byte
	for off := 0; off < int(afterPub.DataSize); {
		n := 1024
		if rem := int(afterPub.DataSize) - off; rem < n {
			n = rem
		}
		r, err := (tpm2.NVRead{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    tpm2.NamedHandle{Handle: idx, Name: after.NVName},
			Size:       uint16(n), Offset: uint16(off),
		}).Execute(tr)
		if err != nil {
			t.Fatalf("NV_Read at %d: %v", off, err)
		}
		got = append(got, r.Data.Buffer...)
		off += n
	}
	if len(got) != int(afterPub.DataSize) {
		t.Fatalf("read %d bytes, the served public area says %d", len(got), afterPub.DataSize)
	}
	if bytes.Equal(got, original) {
		t.Fatal("NV_Read served the original certificate under the fault")
	}
	// The substitute is a well-formed certificate under the same CA whose key
	// is not the EK's.
	cert, err := x509.ParseCertificate(got)
	if err != nil {
		t.Fatalf("parsing the substitute: %v", err)
	}
	if publicEqual(cert.PublicKey, s.EKPublic(tpmsim.EKECCP256)) {
		t.Fatal("the substitute carries the EK key")
	}
	leaf := *cert
	leaf.UnhandledCriticalExtensions = nil
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       rootsOf(s.EKCA()),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: cert.NotBefore,
	}); err != nil {
		t.Fatalf("the substitute does not chain to the EK CA: %v", err)
	}

	// Both NV commands log one event each for the fault.
	n := 0
	for _, e := range s.Events() {
		if e.Kind == tpmsim.FaultWrongEKCert {
			n++
			if e.Detail["nv_index"] != "1c0000a" {
				t.Fatalf("event detail %+v", e.Detail)
			}
		}
	}
	if n < 2 {
		t.Fatalf("logged %d wrong_ek_cert events, want one per NV command", n)
	}

	// Removing the fault restores the stored view; the stored NV never changed.
	remove()
	restored, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic after remove: %v", err)
	}
	restoredPub, _ := restored.NVPublic.Contents()
	if restoredPub.DataSize != beforePub.DataSize || !bytes.Equal(restored.NVName.Buffer, before.NVName.Buffer) {
		t.Fatal("removing the fault did not restore the stored NV")
	}
	back, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: idx, Name: restored.NVName}, Size: uint16(beforePub.DataSize)}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read after remove: %v", err)
	}
	if !bytes.Equal(back.Data.Buffer, original) {
		t.Fatal("the stored certificate changed")
	}
}

// digestOf hashes a marshalled TPMS_NV_PUBLIC the way its NV name does.
func digestOf(t *testing.T, pub *tpm2.TPMSNVPublic) []byte {
	t.Helper()
	sum := sha256.Sum256(tpm2.Marshal(*pub))
	return sum[:]
}

// TestFaultResponseCodeKind checks the generic response-code kind.
func TestFaultResponseCodeKind(t *testing.T) {
	s := faultHarness(t)
	kind := tpmsim.ResponseCodeKind(tpm2.TPMRCRetry)
	if kind != "rc:0x922" {
		t.Fatalf("ResponseCodeKind(0x922) = %q", kind)
	}
	remove := s.Inject(tpmsim.Fault{Kind: kind, Times: 1})
	defer remove()
	if err := getCapability(t, s); !errors.Is(err, tpm2.TPMRCRetry) {
		t.Fatalf("GetCapability: %v", err)
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("after Times: %v", err)
	}
}

// TestFaultUnknownKindPanics checks Inject refuses a kind this TPM cannot serve.
func TestFaultUnknownKindPanics(t *testing.T) {
	s := faultHarness(t)
	defer func() {
		if recover() == nil {
			t.Fatal("Inject did not panic on an unknown kind")
		}
	}()
	s.Inject(tpmsim.Fault{Kind: "not-a-fault"})
}

// TestFaultOnMissingAuthorization checks that a fault which answers a command
// that is missing its authorization area is the response the caller sees, that
// it spends its Times, and that the next command gets the ordinary refusal.
func TestFaultOnMissingAuthorization(t *testing.T) {
	s := faultHarness(t)
	// A well-framed NV_Read with no authorization area.
	cmd := []byte{
		0x80, 0x01, 0, 0, 0, 0x12, 0, 0, 0x01, 0x4e,
		0x40, 0, 0, 0x01, 0x01, 0x50, 0, 0x20,
		0x00, 0x04, 0x00, 0x00,
	}
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	tr := s.Transport()

	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1})
	defer remove()

	out, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if rc := binary.BigEndian.Uint32(out[6:10]); rc != uint32(tpm2.TPMRCRetry) {
		t.Fatalf("first response is %#x, want the retry the event records", rc)
	}
	ev := s.Events()
	if len(ev) != 1 || ev[0].Kind != tpmsim.FaultRetry || ev[0].Detail["rc"] != "922" {
		t.Fatalf("events %+v, want exactly one retry", ev)
	}
	if ev[0].Detail["command"] != "TPM2_NV_Read" {
		t.Fatalf("event command %q", ev[0].Detail["command"])
	}
	// The fault is spent, so the ordinary refusal comes next.
	out, err = tr.Send(cmd)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if rc := binary.BigEndian.Uint32(out[6:10]); rc != uint32(tpm2.TPMRCAuthMissing) {
		t.Fatalf("second response is %#x, want TPM_RC_AUTH_MISSING", rc)
	}
	if n := len(s.Events()); n != 1 {
		t.Fatalf("logged %d events, want 1", n)
	}
	// The sequence still advanced once per well-framed command.
	if out, err := tr.Send(cmd); err != nil || binary.BigEndian.Uint32(out[6:10]) != uint32(tpm2.TPMRCAuthMissing) {
		t.Fatalf("third response: %v %x", err, out)
	}
}

// TestFaultMatcherCannotCorruptTheRequest checks that a Match callback gets its
// own copy of the request, so a callback that writes to it cannot change the
// command or what a later callback and the handler see.
func TestFaultMatcherCannotCorruptTheRequest(t *testing.T) {
	s := faultHarness(t)
	tr := s.Transport()
	idx := tpm2.TPMHandle(0x01500070)
	pub := tpm2.TPMSNVPublic{NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256, DataSize: 4}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr); err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}

	var secondSaw []tpm2.TPMHandle
	// The first matcher scribbles on the request and declines to match.
	remove1 := s.Inject(tpmsim.Fault{
		Kind: tpmsim.FaultRetry,
		Match: func(r tpmsim.Request) bool {
			for i := range r.Handles {
				r.Handles[i] = 0
			}
			r.Handles = append(r.Handles, 0xdeadbeef)
			r.Command = 0
			return false
		},
	})
	defer remove1()
	// The second matcher records what it sees and also declines.
	remove2 := s.Inject(tpmsim.Fault{
		Kind: tpmsim.FaultRetry,
		Match: func(r tpmsim.Request) bool {
			secondSaw = append([]tpm2.TPMHandle(nil), r.Handles...)
			if r.Command != tpm2.TPMCCNVReadPublic {
				t.Errorf("the second matcher saw command %#x", uint32(r.Command))
			}
			return false
		},
	})
	defer remove2()

	if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr); err != nil {
		t.Fatalf("NV_ReadPublic after the matchers: %v, want success", err)
	}
	if len(secondSaw) != 1 || secondSaw[0] != idx {
		t.Fatalf("the second matcher saw handles %v, want [%#x]", secondSaw, idx)
	}
	// The handler also saw the original request: the index it read is the one
	// that was defined.
	r, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	p, err := r.NVPublic.Contents()
	if err != nil {
		t.Fatalf("NVPublic: %v", err)
	}
	if p.NVIndex != tpm2.TPMIRHNVIndex(idx) {
		t.Fatalf("the handler read index %#x, want %#x", uint32(p.NVIndex), uint32(idx))
	}
}

// TestFaultSubstituteIsCommandLocal checks that the substituted certificate is
// chosen per command and never leaks into a command the fault does not serve.
func TestFaultSubstituteIsCommandLocal(t *testing.T) {
	s := faultHarness(t)
	tr := s.Transport()
	idx := algNV(tpmsim.EKECCP256)
	original := s.EKCertificate(tpmsim.EKECCP256)

	// Only TPM2_NV_ReadPublic is served; TPM2_NV_Read is not.
	remove := s.Inject(tpmsim.Fault{
		Kind:  tpmsim.FaultWrongEKCert,
		Match: func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCNVReadPublic },
	})
	defer remove()

	r, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	pub, err := r.NVPublic.Contents()
	if err != nil {
		t.Fatalf("NVPublic: %v", err)
	}
	// The read is not served by the fault, so it must be sized against the
	// stored index, not against the substituted public area NV_ReadPublic
	// reported.
	got, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: r.NVName},
		Size:       uint16(len(original)),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read: %v", err)
	}
	// The read was not served by the fault, so it returns the stored
	// certificate, even though NV_ReadPublic described the substitute.
	if !bytes.Equal(got.Data.Buffer, original) {
		t.Fatal("the substitute leaked into a command the fault does not serve")
	}
	if len(got.Data.Buffer) != len(original) {
		t.Fatalf("NV_Read returned %d bytes, want %d", len(got.Data.Buffer), len(original))
	}
	_ = pub
	// The stored NV never changed.
	remove()
	r2, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic after remove: %v", err)
	}
	pub2, _ := r2.NVPublic.Contents()
	if pub2.DataSize != uint16(len(original)) {
		t.Fatalf("the stored dataSize is %d, want %d", pub2.DataSize, len(original))
	}
}
