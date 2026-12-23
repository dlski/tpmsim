package refsim

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// bankAllocationReadBanks returns the assigned PCR banks in the order
// reported by TPM2_GetCapability(TPM_CAP_PCRS).
func bankAllocationReadBanks(t *testing.T, tr transport.TPM) *tpm2.TPMLPCRSelection {
	t.Helper()
	r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, Property: 0, PropertyCount: 16}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(TPM_CAP_PCRS): %v", err)
	}
	sel, err := r.CapabilityData.Data.AssignedPCR()
	if err != nil {
		t.Fatalf("AssignedPCR: %v", err)
	}
	return sel
}

func bankAllocationWantBanks(t *testing.T, sel *tpm2.TPMLPCRSelection, algs ...tpm2.TPMAlgID) {
	t.Helper()
	if len(sel.PCRSelections) != len(algs) {
		t.Fatalf("assigned PCR banks = %+v, want algorithms %v", sel.PCRSelections, algs)
	}
	for i, alg := range algs {
		one := sel.PCRSelections[i]
		if one.Hash != alg || !bytes.Equal(one.PCRSelect, []byte{0xff, 0xff, 0xff}) {
			t.Fatalf("assigned bank %d = %+v, want algorithm %v with all 24 PCRs", i, one, alg)
		}
	}
}

func bankAllocationSelection(entries ...tpm2.TPMSPCRSelection) tpm2.TPMLPCRSelection {
	return tpm2.TPMLPCRSelection{PCRSelections: entries}
}

func bankAllocationMask(alg tpm2.TPMAlgID, full bool) tpm2.TPMSPCRSelection {
	mask := []byte{0, 0, 0}
	if full {
		mask = []byte{0xff, 0xff, 0xff}
	}
	return tpm2.TPMSPCRSelection{Hash: alg, PCRSelect: mask}
}

// bankAllocationCall sends TPM2_PCR_Allocate with an empty platform password
// authorization. go-tpm v0.9.8 has no typed PCR_Allocate command, so the
// typed selection is wrapped in the standard session-tagged command frame.
func bankAllocationCall(t *testing.T, tr transport.TPM, sel tpm2.TPMLPCRSelection) (uint32, []byte) {
	t.Helper()
	return sendPasswordCommand(t, tr, tpm2.TPMCCPCRAllocate, tpm2.TPMRHPlatform, tpm2.Marshal(sel))
}

// This profile requires SHA-256. A successful reference request stays
// pending until reset, so the active inventory is unchanged on every device.
func TestBankAllocationSHA256(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			rc, body := bankAllocationCall(t, tr, bankAllocationSelection(bankAllocationMask(tpm2.TPMAlgSHA256, false)))
			if engine == "platform" {
				if rc != uint32(tpm2.TPMRCPCR) || len(body) != 0 {
					t.Fatalf("remove SHA-256: rc=%#x body=%x", rc, body)
				}
			} else {
				if rc != 0 {
					t.Fatalf("remove SHA-256: rc=%#x", rc)
				}
				bankAllocationCheckResult(t, body, 24*(20+48+64))
			}
			bankAllocationWantBanks(t, bankAllocationReadBanks(t, tr), tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512)
		})
	}
}

type bankAllocationResult struct {
	success   uint8
	maxPCR    uint32
	needed    uint32
	available uint32
}

func bankAllocationParse(t *testing.T, body []byte) bankAllocationResult {
	t.Helper()
	if len(body) < 4 {
		t.Fatalf("PCR_Allocate response has %d bytes: %x", len(body), body)
	}
	n := int(binary.BigEndian.Uint32(body[:4]))
	if n != 13 || len(body) != 4+n+5 {
		t.Fatalf("PCR_Allocate parameter size %d in %d-byte body %x, want 13 parameters and 5-byte password response", n, len(body), body)
	}
	p := body[4 : 4+n]
	return bankAllocationResult{
		success:   p[0],
		maxPCR:    binary.BigEndian.Uint32(p[1:5]),
		needed:    binary.BigEndian.Uint32(p[5:9]),
		available: binary.BigEndian.Uint32(p[9:13]),
	}
}

func bankAllocationCheckResult(t *testing.T, body []byte, needed uint32) {
	t.Helper()
	got := bankAllocationParse(t, body)
	// All three tested engines report 24 PCRs and space for SHA-1, SHA-256,
	// SHA-384 and SHA-512: 24*(20+32+48+64) = 3936 bytes.
	want := bankAllocationResult{success: 1, maxPCR: 24, needed: needed, available: 3936}
	if got != want {
		t.Fatalf("PCR_Allocate result = %+v, want %+v", got, want)
	}
}

func TestBankAllocation(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			allBanks := []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512}
			bankAllocationWantBanks(t, bankAllocationReadBanks(t, tr), allBanks...)

			// Disabling every bank is refused with TPM_RC_PCR on all
			// engines and must not return parameters or disturb the banks.
			rc, body := bankAllocationCall(t, tr, bankAllocationSelection(
				bankAllocationMask(tpm2.TPMAlgSHA1, false),
				bankAllocationMask(tpm2.TPMAlgSHA256, false),
				bankAllocationMask(tpm2.TPMAlgSHA384, false),
				bankAllocationMask(tpm2.TPMAlgSHA512, false),
			))
			if rc != uint32(tpm2.TPMRCPCR) || len(body) != 0 {
				t.Fatalf("disable all banks: rc=0x%x body=%x, want TPM_RC_PCR (0x%x) and no body", rc, body, uint32(tpm2.TPMRCPCR))
			}
			bankAllocationWantBanks(t, bankAllocationReadBanks(t, tr), allBanks...)

			// Omit SHA-256 so it is preserved, and disable SHA-384 and
			// SHA-512. Size needed is 24*(20+32) = 1248 bytes.
			rc, body = bankAllocationCall(t, tr, bankAllocationSelection(
				bankAllocationMask(tpm2.TPMAlgSHA384, false),
				bankAllocationMask(tpm2.TPMAlgSHA512, false),
			))
			if rc != 0 {
				t.Fatalf("PCR_Allocate disable SHA-384/SHA-512: rc=0x%x body=%x", rc, body)
			}
			bankAllocationCheckResult(t, body, 24*(20+32))
			// Allocation is deferred: assigned banks stay unchanged until a
			// CLEAR reset activates the new allocation.
			bankAllocationWantBanks(t, bankAllocationReadBanks(t, tr), allBanks...)
		})
	}
}

func bankAllocationPendingChange(t *testing.T, tr transport.TPM) {
	t.Helper()
	rc, body := bankAllocationCall(t, tr, bankAllocationSelection(
		bankAllocationMask(tpm2.TPMAlgSHA384, false),
		bankAllocationMask(tpm2.TPMAlgSHA512, false),
	))
	if rc != 0 {
		t.Fatalf("PCR_Allocate disable SHA-384/SHA-512: rc=0x%x body=%x", rc, body)
	}
	bankAllocationCheckResult(t, body, 24*(20+32))
	bankAllocationWantBanks(t, bankAllocationReadBanks(t, tr),
		tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512)
}

func bankAllocationCheckActivated(t *testing.T, tr transport.TPM, engine string) {
	t.Helper()
	sel := bankAllocationReadBanks(t, tr)
	entries := sel.PCRSelections
	// After activation the platform profile removes disabled banks from
	// TPM_CAP_PCRS, while the Microsoft and tested libtpms references keep
	// the disabled SHA-384 and SHA-512 selections with zero masks.
	wantEntries := 2
	if engine != "platform" {
		wantEntries = 4
	}
	if len(entries) != wantEntries {
		t.Fatalf("assigned PCR banks = %+v, want %d entries", entries, wantEntries)
	}
	bankAllocationWantBanks(t, &tpm2.TPMLPCRSelection{PCRSelections: entries[:2]},
		tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256)
	for i, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512} {
		if wantEntries == 2 {
			break
		}
		one := entries[2+i]
		if one.Hash != alg || !bytes.Equal(one.PCRSelect, []byte{0, 0, 0}) {
			t.Fatalf("disabled bank %d = %+v, want algorithm %v with zero mask", 2+i, one, alg)
		}
	}
	// Omitted SHA-256 was preserved and remains usable after the reset.
	_, pcr7, pcr16 := readPCRPair(t, tr)
	if pcr7 != [32]byte{} || pcr16 != [32]byte{} {
		t.Fatalf("fresh SHA-256 PCRs after reset: PCR 7 %x, PCR 16 %x, want zero", pcr7, pcr16)
	}
}

func TestBankAllocationResetActivation(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			switch engine {
			case "platform":
				tr := stateEngine(t, engine)
				bankAllocationPendingChange(t, tr)
				if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
					t.Fatal(err)
				}
				if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); err != nil {
					t.Fatal(err)
				}
				bankAllocationCheckActivated(t, tr, engine)
			case "Microsoft":
				// The Microsoft wrapper owns the power cycle in Reset, which
				// sends Shutdown CLEAR and Startup CLEAR; a Startup command
				// after Shutdown alone reports TPM_RC_INITIALIZE.
				s, err := simulator.Get()
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				tr := transport.FromReadWriteCloser(s)
				bankAllocationPendingChange(t, tr)
				if err := s.Reset(); err != nil {
					t.Fatal(err)
				}
				bankAllocationCheckActivated(t, tr, engine)
			case "swtpm":
				// swtpm needs a new process after Shutdown CLEAR; only the
				// temporary state directory survives the power cycle.
				dir := t.TempDir()
				if !t.Run("shutdown", func(t *testing.T) {
					tr := bootSWTPM(t, dir, tpm2.TPMSUClear)
					bankAllocationPendingChange(t, tr)
					if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
						t.Fatal(err)
					}
				}) {
					return
				}
				bankAllocationCheckActivated(t, bootSWTPM(t, dir, tpm2.TPMSUClear), engine)
			}
		})
	}
}
