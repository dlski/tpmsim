package refsim

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

type transition struct {
	name              string
	shutdown, startup tpm2.TPMSU
}

// Part 1 §9.2 distinguishes Reset, Restart and Resume. Use the Microsoft
// harness only for Reset, which requires both CLEAR transitions here.
func TestLifecycleParity(t *testing.T) {
	for _, tc := range []transition{
		{"reset", tpm2.TPMSUClear, tpm2.TPMSUClear},
		{"restart", tpm2.TPMSUState, tpm2.TPMSUClear},
		{"resume", tpm2.TPMSUState, tpm2.TPMSUState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("platform", func(t *testing.T) {
				tr := platformOrReference(t, "platform")
				defer tr.Close()
				before := prepareBoot(t, tr, 21)
				if _, err := (tpm2.Shutdown{ShutdownType: tc.shutdown}).Execute(tr); err != nil {
					t.Fatal(err)
				}
				if _, err := (tpm2.Startup{StartupType: tc.startup}).Execute(tr); err != nil {
					t.Fatal(err)
				}
				checkBoot(t, tr, tc, before)
			})
			if tc.shutdown == tpm2.TPMSUClear {
				t.Run("Microsoft", func(t *testing.T) {
					s, err := simulator.Get()
					if err != nil {
						t.Fatal(err)
					}
					defer s.Close()
					tr := transport.FromReadWriteCloser(s)
					before := prepareBoot(t, tr, 21)
					if err := s.Reset(); err != nil {
						t.Fatal(err)
					}
					checkBoot(t, tr, tc, before)
				})
			}
			if os.Getenv("TPMSIM_SWTPM") == "1" {
				t.Run("swtpm", func(t *testing.T) {
					dir := t.TempDir()
					var before bootEvidence
					if !t.Run("shutdown", func(t *testing.T) {
						tr := bootSWTPM(t, dir, tpm2.TPMSUClear)
						before = prepareBoot(t, tr, 20)
						if _, err := (tpm2.Shutdown{ShutdownType: tc.shutdown}).Execute(tr); err != nil {
							t.Fatal(err)
						}
					}) {
						return
					}
					checkBoot(t, bootSWTPM(t, dir, tc.startup), tc, before)
				})
			}
		})
	}
}

type bootState struct {
	reset, restart, updates uint32
	pcr7, pcr16             [32]byte
}

func observeBoot(t *testing.T, tr transport.TPM) bootState {
	t.Helper()
	r, err := (tpm2.ReadClock{}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	c := r.CurrentTime.ClockInfo
	if !c.Safe {
		t.Error("unsafe clock on orderly boot")
	}
	count, pcr7, pcr16 := readPCRPair(t, tr)
	return bootState{c.ResetCount, c.RestartCount, count, pcr7, pcr16}
}

type bootEvidence struct {
	tracked uint32
	bootState
	saved         tpm2.TPMSContext
	digest        [32]byte
	normal, clear bootKey
}

type bootKey struct {
	ctx  tpm2.TPMSContext
	name []byte
}

func checkBootName(t *testing.T, tr transport.TPM, h tpm2.TPMHandle, name []byte) {
	t.Helper()
	pub, err := (tpm2.ReadPublic{ObjectHandle: h}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.Name.Buffer, name) {
		t.Errorf("primary Name %x, want %x", pub.Name.Buffer, name)
	}
}

func saveBootKey(t *testing.T, tr transport.TPM, clear bool) bootKey {
	t.Helper()
	tmpl := tpm2.ECCSRKTemplate
	tmpl.ObjectAttributes.STClear = clear
	key, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tmpl)}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	checkBootName(t, tr, key.ObjectHandle, key.Name.Buffer)
	saved, err := (tpm2.ContextSave{SaveHandle: key.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	return bootKey{saved.Context, key.Name.Buffer}
}

func prepareBoot(t *testing.T, tr transport.TPM, tracked uint32) bootEvidence {
	t.Helper()
	if got := observeBoot(t, tr).updates; got != tracked {
		t.Fatalf("profile starts at %d updates, expected %d", got, tracked)
	}
	extendPCR(t, tr, 7, [32]byte{})
	extendPCR(t, tr, 16, [32]byte{})
	before := observeBoot(t, tr)
	if before.pcr7 == [32]byte{} || before.pcr16 == [32]byte{} {
		t.Fatal("PCR precondition not met")
	}
	ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
	if _, err := (tpm2.PolicyAuthValue{PolicySession: ps}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.PolicyPCR{PolicySession: ps}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	digest := readPolicyStateDigest(t, tr, ps)
	saved, err := (tpm2.ContextSave{SaveHandle: ps}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	return bootEvidence{tracked, before, saved.Context, digest, saveBootKey(t, tr, false), saveBootKey(t, tr, true)}
}

func checkBoot(t *testing.T, tr transport.TPM, tc transition, before bootEvidence) {
	t.Helper()
	// The tested libtpms profile counts 20 PCRs, the other profiles 21.
	// All three save 0..15. Only rebuilt, tracked PCRs advance the generation.
	want := bootState{reset: before.reset, restart: before.restart + 1, updates: before.updates + before.tracked}
	if tc.shutdown == tpm2.TPMSUClear {
		want.reset++
		want.restart = 0
		want.updates = before.tracked
	}
	if tc.startup == tpm2.TPMSUState {
		want.pcr7 = before.pcr7
		want.updates -= 16
	}
	got := observeBoot(t, tr)
	t.Logf("before updates=%d after=%d", before.updates, got.updates)
	if got != want {
		t.Errorf("after %s: got %+v, want %+v", tc.name, got, want)
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); !errors.Is(err, tpm2.TPMRCInitialize) {
		t.Fatalf("second startup: %v", err)
	}
	if observeBoot(t, tr) != got {
		t.Fatal("refused Startup changed boot state")
	}

	for _, c := range []struct {
		name     string
		ctx      tpm2.TPMSContext
		wantName []byte
		survives bool
	}{
		{"policy", before.saved, nil, tc.shutdown == tpm2.TPMSUState},
		{"ordinary", before.normal.ctx, before.normal.name, tc.shutdown == tpm2.TPMSUState},
		{"stClear", before.clear.ctx, before.clear.name, tc.startup == tpm2.TPMSUState},
	} {
		r, err := (tpm2.ContextLoad{Context: c.ctx}).Execute(tr)
		if !c.survives {
			if !errors.Is(err, tpm2.TPMRCIntegrity) {
				t.Errorf("%s should expire, got %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("restore %s: %v", c.name, err)
			continue
		}
		if c.name == "policy" {
			if got := readPolicyStateDigest(t, tr, r.LoadedHandle); got != before.digest {
				t.Error("policy digest changed")
			}
			// Even when selected PCR bytes repeat, rebuilding tracked PCRs
			// invalidates a policy assertion made in the prior generation.
			if _, err := (tpm2.PolicyPCR{PolicySession: r.LoadedHandle}).Execute(tr); !errors.Is(err, tpm2.TPMRCPCRChanged) {
				t.Errorf("reusing pre-boot PCR assertion: %v", err)
			}
		} else {
			checkBootName(t, tr, r.LoadedHandle, c.wantName)
		}
	}
}
