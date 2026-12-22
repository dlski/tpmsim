package conformance_test

import (
	"errors"
	"testing"
	"time"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// A ReadClock before the transition must never decide whether a policy in
// the next epoch will be accepted (Part 1 §33 and Part 3 §23.2.2).
func TestPolicyTimeAfterClearStart(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		restart, wire, readFirst bool
	}{
		{"host reset", false, false, false},
		{"wire reset", false, true, false},
		{"host reset after read", false, false, true},
		{"host restart", true, false, false},
		{"wire restart", true, true, false},
		{"host restart after read", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1800000000, 0)
			s := openBasicPlatform(t, tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithSeed([]byte("policy-time")))
			tr := s.Transport()
			now = now.Add(8 * time.Second)
			if tc.readFirst {
				if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
					t.Fatal(err)
				}
			}
			if tc.wire {
				mode := tpm2.TPMSUClear
				if tc.restart {
					mode = tpm2.TPMSUState
				}
				if _, err := (tpm2.Shutdown{ShutdownType: mode}).Execute(tr); err != nil {
					t.Fatal(err)
				}
				if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); err != nil {
					t.Fatal(err)
				}
			} else if tc.restart {
				if err := s.Restart(); err != nil {
					t.Fatal(err)
				}
			} else if err := s.Reset(); err != nil {
				t.Fatal(err)
			}

			r, err := (tpm2.ReadClock{}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if r.CurrentTime.Time != 0 || r.CurrentTime.ClockInfo.Clock != 8000 {
				t.Fatalf("after start: %+v", r.CurrentTime)
			}
			handle, _ := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
			// Empty nonce names an absolute time, rounded to whole seconds
			// by the reference algorithm. Equality is still valid.
			request := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, Expiration: 3}
			start := now
			for _, seconds := range []int{0, 2, 3, 4} {
				now = start.Add(time.Duration(seconds) * time.Second)
				_, err := request.Execute(tr)
				if seconds <= 3 && err != nil {
					t.Fatalf("after %d seconds: %v", seconds, err)
				}
				if seconds > 3 {
					wantPolicyRC(t, "after deadline", err, 0x440|uint32(tpm2.TPMRCExpired))
				}
			}
		})
	}
}

func TestStartupRejectsAuthorizationArea(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("startup sessions")))
	tr := s.Transport()
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	cmd := tpm2.Startup{StartupType: tpm2.TPMSUClear}
	if _, err := cmd.Execute(tr, tpm2.PasswordAuth(nil)); !errors.Is(err, tpm2.TPMRCAuthContext) {
		t.Fatalf("Startup with session: %v", err)
	}
	if _, err := cmd.Execute(tr); err != nil {
		t.Fatalf("retry without session: %v", err)
	}
}

// The same malformed TPML_PCR_SELECTION belongs to three different
// parameter positions in these command layouts (Part 2, Table 15).
func TestPCRSelectionErrorLocations(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("selection position")))
	tr := s.Transport()
	bad := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1}},
	}}
	_, err := (tpm2.PCRRead{PCRSelectionIn: bad}).Execute(tr)
	wantPolicyRC(t, "PCR_Read", err, 0x1c4)

	pub := tpm2.New2B(tpm2.ECCSRKTemplate)
	_, err = (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: pub, CreationPCR: bad}).Execute(tr)
	wantPolicyRC(t, "CreatePrimary", err, 0x4c4)

	parent := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	child := tpm2.New2B(signTemplate(tpm2.TPMAlgECC))
	_, err = (tpm2.Create{ParentHandle: tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}, InPublic: child, CreationPCR: bad}).Execute(tr)
	wantPolicyRC(t, "Create", err, 0x4c4)

	signer := createPrimary(t, tr, tpm2.TPMRHOwner, signTemplate(tpm2.TPMAlgECC))
	_, err = (tpm2.Quote{SignHandle: tpm2.NamedHandle{Handle: signer.ObjectHandle, Name: signer.Name}, PCRSelect: bad}).Execute(tr)
	wantPolicyRC(t, "Quote", err, 0x3c4)
}

// Unknown commands normally reach general test faults. During a paired
// shutdown they must not be able to consume the saved state or the fault.
func TestPendingResumeSkipsUnknownCommandFault(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("retained-state")))
	tr := s.Transport()
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	const unknown tpm2.TPMCC = 0x200000ff
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultUnexpectedReset, Times: 1,
		Match: func(req tpmsim.Request) bool { return req.Command == unknown }})
	defer remove()
	rc, _ := basicPlatformCall(t, s, unknown)
	if rc != uint32(tpm2.TPMRCCommandCode) || len(s.Events()) != 0 {
		t.Fatalf("pending resume: rc=%#x events=%d", rc, len(s.Events()))
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	rc, _ = basicPlatformCall(t, s, unknown)
	if rc != uint32(tpm2.TPMRCCommandCode) || len(s.Events()) != 1 {
		t.Fatalf("after resume: rc=%#x events=%d", rc, len(s.Events()))
	}
}

// A restart preserves saved sessions. Restoring one must not renew its nonce.
func TestSavedPolicyDeadlineAfterRestart(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s := openBasicPlatform(t, tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithSeed([]byte("saved-policy-time")))
	tr := s.Transport()
	handle, nonce := startPolicySecretSession(t, tr, tpm2.TPMSEPolicy)
	saved, err := (tpm2.ContextSave{SaveHandle: handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(8 * time.Second)
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (tpm2.PolicySecret{
		AuthHandle:    tpm2.TPMRHEndorsement,
		PolicySession: loaded.LoadedHandle,
		NonceTPM:      tpm2.TPM2BNonce{Buffer: nonce},
		Expiration:    3,
	}).Execute(tr)
	wantPolicyRC(t, "saved nonce deadline", err, 0x440|uint32(tpm2.TPMRCExpired))
}

// Part 1 §27. A clear start expires earlier stClear saves. A fresh save
// must still load, and a later restart cannot revive the previous one.
func TestSavedObjectsAcrossRestarts(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("context-lifetime")))
	tr := s.Transport()
	save := func(clear bool) tpm2.TPMSContext {
		t.Helper()
		tmpl := tpm2.ECCSRKTemplate
		tmpl.ObjectAttributes.STClear = clear
		key := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
		saved, err := (tpm2.ContextSave{SaveHandle: key.ObjectHandle}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		return saved.Context
	}
	check := func(ctx tpm2.TPMSContext, want error) {
		t.Helper()
		_, err := (tpm2.ContextLoad{Context: ctx}).Execute(tr)
		if !errors.Is(err, want) {
			t.Fatalf("load sequence %d: %v, want %v", ctx.Sequence, err, want)
		}
	}
	ordinary, old := save(false), save(true)
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	check(old, tpm2.TPMRCIntegrity)
	check(ordinary, nil)
	current := save(true)
	check(current, nil)
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	check(old, tpm2.TPMRCIntegrity)
	check(current, tpm2.TPMRCIntegrity)
	check(ordinary, nil)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	check(ordinary, tpm2.TPMRCIntegrity)
}
