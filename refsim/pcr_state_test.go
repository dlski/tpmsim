package refsim

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Read a saved and a non-saved PCR together. Verify the TPM returned the
// requested bank and indices before assigning meaning to the two values.
func readPCRPair(t *testing.T, tr transport.TPM) (uint32, [32]byte, [32]byte) {
	t.Helper()
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x80, 0, 1}},
	}}
	p, err := (tpm2.PCRRead{PCRSelectionIn: selection}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	d := p.PCRValues.Digests
	if !bytes.Equal(tpm2.Marshal(p.PCRSelectionOut), tpm2.Marshal(selection)) || len(d) != 2 || len(d[0].Buffer) != 32 || len(d[1].Buffer) != 32 {
		t.Fatal("missing SHA-256 PCRs 7 and 16")
	}
	return p.PCRUpdateCounter, [32]byte(d[0].Buffer), [32]byte(d[1].Buffer)
}

func extendPCR(t *testing.T, tr transport.TPM, index tpm2.TPMHandle, digest [32]byte) {
	t.Helper()
	if _, err := (tpm2.PCRExtend{PCRHandle: index, Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
		{HashAlg: tpm2.TPMAlgSHA256, Digest: digest[:]},
	}}}).Execute(tr); err != nil {
		t.Fatal(err)
	}
}

func TestPCRStateWorkflow(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			// Part 1 §14.9 permits profile-specific exemptions. PCR 16 changes
			// bytes on all three devices, but does not advance this libtpms build.
			initial, step := uint32(21), uint32(1)
			if engine == "swtpm" {
				initial, step = 20, 0
			}
			check := func(want uint32, want7, want16 [32]byte) {
				t.Helper()
				count, p7, p16 := readPCRPair(t, tr)
				if count != want || p7 != want7 || p16 != want16 {
					t.Fatalf("generation %d, PCR 7 %x, PCR 16 %x; want %d, %x, %x", count, p7, p16, want, want7, want16)
				}
			}
			var zero [32]byte
			check(initial, zero, zero)
			input := sha256.Sum256([]byte("extend-pcr16"))
			extendPCR(t, tr, 16, input)
			first := sha256.Sum256(append(zero[:], input[:]...))
			check(initial+step, zero, first)

			event := []byte("event-pcr16")
			_, err := (tpm2.PCREvent{PCRHandle: tpm2.TPMHandle(16), EventData: tpm2.TPM2BEvent{Buffer: event}}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			eventHash := sha256.Sum256(event)
			// The typed PCREvent response in go-tpm v0.9.8 is empty.
			// Verify the four-bank counter delta and the measured SHA-256 value.
			check(initial+5*step, zero, sha256.Sum256(append(first[:], eventHash[:]...)))
			if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(16)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			check(initial+6*step, zero, zero)
			extendPCR(t, tr, 7, input)
			check(initial+6*step+1, first, zero)
			if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(7)}).Execute(tr); !errors.Is(err, tpm2.TPMRCLocality) {
				t.Fatalf("PCR_Reset(7): %v", err)
			}
			check(initial+6*step+1, first, zero)
		})
	}
}
