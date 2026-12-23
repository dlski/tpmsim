package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func TestCloseRetryAndReopenIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "state")
	open := func() *TPM {
		s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), true, 8, WithSeed([]byte("architecture")), WithStatePath(path))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	before, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if s.Close() == nil {
			t.Fatal("missing directory accepted")
		}
		current, page, err := s.Capture(8)
		if err != nil || current.Instance.Closed || current.Persistent.Shutdown != before.Persistent.Shutdown || page.LatestCursor != before.Observation.Cursor {
			t.Fatal("failed save published a close")
		}
	}
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	re := open()
	defer re.Close()
	after, err := re.Snapshot()
	if err != nil || after.Observation.Stream == before.Observation.Stream || len(before.Persistent.EKs) == 0 || len(after.Persistent.EKs) != len(before.Persistent.EKs) {
		t.Fatal("bad reopen")
	}
	for i, key := range after.Persistent.EKs {
		if len(key.Name) == 0 || !bytes.Equal(key.Name, before.Persistent.EKs[i].Name) {
			t.Fatal("EK name changed")
		}
	}
}

func TestRefusalsBeforeStateChange(t *testing.T) {
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), true, 8, WithSeed([]byte("atomic start")))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.cfg.rand = io.LimitReader(bytes.NewReader(nil), 0)
	if s.Reset() == nil || s.life.shutdown != shutdownNone || s.device.restartCnt != 0 || s.device.resetCount != 0 {
		t.Fatal("failed Reset changed lifecycle")
	}
	// A platform restart preserves the null seed and needs no entropy.
	if err := s.Restart(); err != nil || s.device.restartCnt != 1 || s.device.resetCount != 0 {
		t.Fatalf("restart with existing reset state: %v", err)
	}
	// Shutdown(CLEAR) followed by a byte outside the parameter area.
	rsp, err := s.Transport().Send([]byte{0x80, 1, 0, 0, 0, 13, 0, 0, 1, 0x45, 0, 0, 1})
	if err != nil || len(rsp) != 10 || binary.BigEndian.Uint32(rsp[6:]) != uint32(tpm2.TPMRCSize) || s.life.shutdown != shutdownNone {
		t.Fatalf("trailing Shutdown: %x %v", rsp, err)
	}
}

func TestSessionSlotsAndCapture(t *testing.T) {
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), true, 3, WithSeed([]byte("slot order")))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(kind tpm2.TPMSE) *session {
		ps, err := s.addSession(kind, tpm2.TPMAlgSHA256, make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}
	policy, hm := add(tpm2.TPMSEPolicy), add(tpm2.TPMSEHMAC)
	first, more, err := s.capabilityHandles(0x02000000, 1)
	if err != nil || len(first) != 1 || !more || first[0] != policy.Handle {
		t.Fatalf("first slot: %v %v", first, err)
	}
	last, more, err := s.capabilityHandles(0x02000001, 1)
	if err != nil || len(last) != 1 || more || last[0] != hm.Handle {
		t.Fatalf("second slot: %v %v", last, err)
	}
	tr := s.Transport()
	if _, err := (tpm2.PolicyGetDigest{PolicySession: hm.Handle}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("HMAC used as policy: %v", err)
	}
	saved, err := (tpm2.ContextSave{SaveHandle: hm.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	snap, page, err := s.Capture(1)
	if err != nil || snap.Observation.Cursor != page.LatestCursor || snap.Observation.Stream != page.Stream || len(page.Records) != 1 || len(snap.Startup.SavedSessions) != 1 {
		t.Fatal("inconsistent observation")
	}
	entry := snap.Startup.SavedSessions[0]
	event := page.Records[0]
	if entry.Handle != uint32(hm.Handle) || entry.Sequence != saved.Context.Sequence || entry.Lifetime != hm.Lifetime || len(event.Sessions) != 1 || event.Sessions[0].Lifetime != entry.Lifetime || len(event.Effects) != 1 || event.Effects[0].Kind != inspect.EffectContextSaved {
		t.Fatalf("unjoinable context save: %+v %+v", event, entry)
	}
	snap.Startup.SavedSessions[0].Lifetime = 0
	if _, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	snap, page, err = s.Capture(1)
	if err != nil || len(snap.Startup.SavedSessions) != 0 || len(page.Records) != 1 || len(page.Records[0].Effects) != 2 {
		t.Fatal("missing reload")
	}
	effects := page.Records[0].Effects
	if effects[0].Kind != inspect.EffectContextRestored || effects[0].Lifetime != entry.Lifetime || effects[1].Lifetime == entry.Lifetime {
		t.Fatal("reload reused old installation")
	}
	for i := 0; i < 8; i++ {
		if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
			t.Fatal(err)
		}
	}
	snap, page, err = s.Capture(4)
	if err != nil || len(page.Records) != 3 || page.Missed != 1 || !page.Expired || page.Records[2].Cursor != snap.Observation.Cursor {
		t.Fatal("wrong tail after ring wrap")
	}
}

func TestCaptureDuringCommands(t *testing.T) {
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), true, 5, WithSeed([]byte("snapshot cursor")))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()
	done := make(chan error, 1)
	go func() {
		for range 64 {
			if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 64 {
		snap, page, err := s.Capture(2)
		if err != nil || snap.Observation.Cursor != page.LatestCursor || len(page.Records) > 2 {
			t.Fatal("state and records span different commands")
		}
		if n := len(page.Records); n > 0 && page.Records[n-1].Cursor != snap.Observation.Cursor {
			t.Fatal("missing latest command")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNVAuthorityAndRoles(t *testing.T) {
	s := openNVLockTPM(t)
	idx := tpm2.TPMHandle(0x015000b1)
	_, named := defineNVLockIndex(t, s, idx, tpm2.TPMANV{AuthRead: true, AuthWrite: true, NoDA: true}, 4)
	tr := s.Transport()
	if _, err := (tpm2.NVUndefineSpace{AuthHandle: named, NVIndex: named}).Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("index is not a hierarchy: %v", err)
	}
	if _, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	pub := nvCertTestAKTemplate(tpm2.TPMAlgECC)
	pub.ObjectAttributes.UserWithAuth = false
	pub.AuthPolicy = tpm2.TPM2BDigest{Buffer: make([]byte, 32)}
	signer := nvCertTestCreatePrimary(t, s, pub)
	if _, err := (tpm2.Quote{SignHandle: tpm2.NamedHandle{Handle: signer.Handle, Name: tpm2.TPM2BName{Buffer: signer.Name}}, InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}}).Execute(tr); !errors.Is(err, tpm2.TPMRCAuthUnavailable) {
		t.Fatalf("password used on policy-only signing key: %v", err)
	}
}
