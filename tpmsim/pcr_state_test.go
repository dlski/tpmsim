package tpmsim

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestPCRStateOwner(t *testing.T) {
	t.Run("extend order repeated indices and inactive banks", func(t *testing.T) {
		p := pcrState{
			banks:   pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256)}}.build(),
			counter: 7,
		}
		first := bytes.Repeat([]byte{1}, sha256.Size)
		second := bytes.Repeat([]byte{2}, sha256.Size)
		digests := []tpm2.TPMTHA{
			{HashAlg: tpm2.TPMAlgSHA256, Digest: first},
			{HashAlg: tpm2.TPMAlgSHA512, Digest: bytes.Repeat([]byte{9}, 64)},
			{HashAlg: tpm2.TPMAlgSHA256, Digest: second},
		}
		want1 := sha256.Sum256(append(make([]byte, sha256.Size), first...))
		want2 := sha256.Sum256(append(append([]byte(nil), want1[:]...), second...))

		changes := p.extend(0, digests, true)
		if len(changes) != 2 {
			t.Fatalf("changes = %d, want 2 actual extensions", len(changes))
		}
		if changes[0].bank != tpm2.TPMAlgSHA256 || changes[0].index != 0 || !bytes.Equal(changes[0].value, want1[:]) ||
			changes[1].bank != tpm2.TPMAlgSHA256 || changes[1].index != 0 || !bytes.Equal(changes[1].value, want2[:]) {
			t.Fatalf("changes = %+v, want successive SHA-256 PCR 0 values", changes)
		}
		if p.generation() != 9 || !bytes.Equal(p.banks[0].Values[0], want2[:]) {
			t.Fatalf("state after extend = generation %d value %x", p.generation(), p.banks[0].Values[0])
		}

		before := p.generation()
		if got := p.extend(tpm2.TPMRHNull, digests, true); got != nil || p.generation() != before {
			t.Fatal("null handle changed PCR state or generation")
		}
		if got := p.extend(0, []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA512, Digest: bytes.Repeat([]byte{3}, 64)}}, true); got != nil || p.generation() != before {
			t.Fatal("inactive bank changed PCR state or generation")
		}
		if got := p.extend(0, []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: first}}, false); got != nil || p.generation() != before+1 {
			t.Fatal("unobserved extend returned changes or missed one generation")
		}
	})

	t.Run("reset bank order and one generation", func(t *testing.T) {
		p := pcrState{
			banks:   pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256), uint16(tpm2.TPMAlgSHA384)}}.build(),
			counter: 10,
		}
		for _, b := range p.banks {
			b.Values[16] = bytes.Repeat([]byte{0xaa}, b.Digest)
		}
		changes := p.reset(16, true)
		if len(changes) != 2 || p.generation() != 11 {
			t.Fatalf("reset changes = %d, generation = %d", len(changes), p.generation())
		}
		for i, wantAlg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384} {
			c := changes[i]
			if c.bank != wantAlg || c.index != 16 || !bytes.Equal(c.value, make([]byte, p.banks[i].Digest)) ||
				!bytes.Equal(p.banks[i].Values[16], c.value) {
				t.Fatalf("reset change %d = %+v", i, c)
			}
		}
		if changes := p.reset(16, false); changes != nil || p.generation() != 12 {
			t.Fatal("unobserved reset returned changes or missed one generation")
		}
		empty := pcrState{counter: 4}
		if changes := empty.reset(16, true); changes != nil || empty.generation() != 5 {
			t.Fatal("empty bank reset did not advance generation once")
		}
		before := p.generation()
		p.changed()
		if p.generation() != before+1 {
			t.Fatal("changed did not advance generation once")
		}
	})

	t.Run("start and resume generation", func(t *testing.T) {
		allocation := pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256), uint16(tpm2.TPMAlgSHA384)}}
		p := pcrState{banks: allocation.build(), counter: 5}
		p.start(allocation, false)
		if p.generation() != pcrStartupCounter || len(p.banks) != 2 {
			t.Fatalf("clear start = generation %d banks %d", p.generation(), len(p.banks))
		}
		for _, b := range p.banks {
			if !bytes.Equal(b.Values[0], make([]byte, b.Digest)) {
				t.Fatal("clear start did not initialize PCR 0")
			}
		}
		p.start(allocation, true)
		if p.generation() != 2*pcrStartupCounter {
			t.Fatalf("restart start = generation %d, want %d", p.generation(), 2*pcrStartupCounter)
		}

		before := p.generation()
		saved := make([][]byte, len(p.banks))
		for i, b := range p.banks {
			saved[i] = bytes.Repeat([]byte{byte(0x20 + i)}, b.Digest)
			b.Values[0] = saved[i]
			b.Values[16] = bytes.Repeat([]byte{0x55}, b.Digest)
		}
		p.resume()
		if p.generation() != before+5 {
			t.Fatalf("resume generation = %d, want %d", p.generation(), before+5)
		}
		for i, b := range p.banks {
			if !bytes.Equal(b.Values[0], saved[i]) || !bytes.Equal(b.Values[16], make([]byte, b.Digest)) ||
				!bytes.Equal(b.Values[17], bytes.Repeat([]byte{0xff}, b.Digest)) {
				t.Fatalf("resume bank %d did not copy or reset expected PCRs", i)
			}
		}
	})
}

func TestPCRReadSelectionAndDigestOrder(t *testing.T) {
	s := pcrAllocOpen(t)
	p := &s.startup.pcr
	for _, b := range p.banks {
		for i := range b.Values {
			b.Values[i] = bytes.Repeat([]byte{byte(i)}, b.Digest)
		}
	}
	// The first bank spans both byte boundaries. The second is absent.
	// Only the first two SHA-1 values fit in the eight-digest response.
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x81, 0x81, 0x81, 0xff}},
		{Hash: tpm2.TPMAlgSHA3256, PCRSelect: []byte{1, 0, 0}},
		{Hash: tpm2.TPMAlgSHA1, PCRSelect: []byte{2, 4, 8}},
		{Hash: tpm2.TPMAlgSHA384, PCRSelect: []byte{1, 0, 0}},
	}}
	out, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(s.Transport())
	if err != nil {
		t.Fatal(err)
	}
	want := [][]byte{{0x81, 0x81, 0x81, 0}, {0, 0, 0}, {2, 4, 0}, {0, 0, 0}}
	got := out.PCRSelectionOut.PCRSelections
	if len(got) != len(want) || len(out.PCRValues.Digests) != 8 {
		t.Fatalf("got %d banks and %d values", len(got), len(out.PCRValues.Digests))
	}
	for i, mask := range want {
		if got[i].Hash != sel.PCRSelections[i].Hash || !bytes.Equal(got[i].PCRSelect, mask) {
			t.Errorf("bank %d: got %v, want mask %x in request order", i, got[i], mask)
		}
	}
	var all []byte
	for i, want := range []struct{ index, size int }{
		{0, 32}, {7, 32}, {8, 32}, {15, 32}, {16, 32}, {23, 32},
		{1, 20}, {10, 20}, {19, 20},
		{0, 48},
	} {
		value := bytes.Repeat([]byte{byte(want.index)}, want.size)
		if i < 8 && !bytes.Equal(out.PCRValues.Digests[i].Buffer, value) {
			t.Errorf("digest %d: want PCR %d (%d bytes)", i, want.index, want.size)
		}
		all = append(all, value...)
	}
	sum := sha256.Sum256(all)
	if !bytes.Equal(p.digestFor(sel, tpm2.TPMAlgSHA256), sum[:]) {
		t.Fatal("digest must cover the whole selection in order, including values beyond the read limit")
	}
}
