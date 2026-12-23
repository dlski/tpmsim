package tpmsim

import (
	"bytes"
	"encoding/binary"
	"testing"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

func pcrAllocOpen(t *testing.T) *TPM {
	t.Helper()
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, WithSeed([]byte("pcr-allocate")))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func pcrAllocFull() []byte { return []byte{0xff, 0xff, 0xff} }
func pcrAllocNone() []byte { return []byte{0x00, 0x00, 0x00} }

type pcrAllocEntry struct {
	alg  tpm2.TPMAlgID
	mask []byte
}

func pcrAllocSelection(entries ...pcrAllocEntry) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(entries)))
	for _, e := range entries {
		out = binary.BigEndian.AppendUint16(out, uint16(e.alg))
		out = append(out, byte(len(e.mask)))
		out = append(out, e.mask...)
	}
	return out
}

func pcrAllocCall(t *testing.T, s *TPM, handle tpm2.TPMHandle, params []byte) (uint32, []byte) {
	t.Helper()
	frame := make([]byte, 0, 10+4+4+9+len(params))
	frame = binary.BigEndian.AppendUint16(frame, uint16(tpm2.TPMSTSessions))
	frame = binary.BigEndian.AppendUint32(frame, 0) // patched after framing
	frame = binary.BigEndian.AppendUint32(frame, uint32(tpm2.TPMCCPCRAllocate))
	frame = binary.BigEndian.AppendUint32(frame, uint32(handle))
	// Empty platform password authorization.
	auth := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRSPW))
	auth = binary.BigEndian.AppendUint16(auth, 0)
	auth = append(auth, 0)
	auth = binary.BigEndian.AppendUint16(auth, 0)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(auth)))
	frame = append(frame, auth...)
	frame = append(frame, params...)
	binary.BigEndian.PutUint32(frame[2:6], uint32(len(frame)))

	out, err := s.Transport().Send(frame)
	if err != nil {
		t.Fatalf("Send(PCR_Allocate): %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("PCR_Allocate response has %d bytes: %x", len(out), out)
	}
	code := binary.BigEndian.Uint32(out[6:10])
	if code != 0 {
		return code, append([]byte(nil), out[10:]...)
	}
	if binary.BigEndian.Uint16(out[0:2]) != uint16(tpm2.TPMSTSessions) {
		t.Fatalf("PCR_Allocate success tag = 0x%x", binary.BigEndian.Uint16(out[0:2]))
	}
	if len(out) < 14 {
		t.Fatalf("PCR_Allocate success response is short: %x", out)
	}
	n := int(binary.BigEndian.Uint32(out[10:14]))
	if len(out) != 14+n+5 || !bytes.Equal(out[14+n:], []byte{0, 0, 1, 0, 0}) {
		t.Fatalf("PCR_Allocate response size = %d with %d parameter bytes: %x", len(out), n, out)
	}
	return code, append([]byte(nil), out[14:14+n]...)
}

type pcrAllocResult struct {
	success   uint8
	max       uint32
	needed    uint32
	available uint32
}

func pcrAllocParseResult(t *testing.T, body []byte) pcrAllocResult {
	t.Helper()
	if len(body) != 13 {
		t.Fatalf("PCR_Allocate result is %d bytes, want 13: %x", len(body), body)
	}
	return pcrAllocResult{
		success:   body[0],
		max:       binary.BigEndian.Uint32(body[1:5]),
		needed:    binary.BigEndian.Uint32(body[5:9]),
		available: binary.BigEndian.Uint32(body[9:13]),
	}
}

func pcrAllocWantResult(t *testing.T, body []byte, needed uint32) {
	t.Helper()
	got := pcrAllocParseResult(t, body)
	want := pcrAllocResult{success: 1, max: 24, needed: needed, available: 3936}
	if got != want {
		t.Fatalf("PCR_Allocate result = %+v, want %+v", got, want)
	}
}

func pcrAllocParam1(base tpm2.TPMRC) uint32 { return uint32(base) | 0x40 | (1 << 8) }

func TestPCRAllocationValidAndBuild(t *testing.T) {
	for _, tc := range []struct {
		name   string
		a      pcrAllocation
		valid  bool
		builds int
	}{
		{"zero default", pcrAllocation{}, true, 4},
		{"empty default", pcrAllocation{Banks: []uint16{}}, true, 4},
		{"sha256 only", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256)}}, true, 1},
		{"unordered pair", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA512), uint16(tpm2.TPMAlgSHA256)}}, true, 2},
		{"missing sha256", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA1)}}, false, 0},
		{"duplicate", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256), uint16(tpm2.TPMAlgSHA256)}}, false, 0},
		{"unsupported", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256), 0x1234}}, false, 0},
		{"null alg", pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256), uint16(tpm2.TPMAlgNull)}}, false, 0},
	} {
		if got := tc.a.valid(); got != tc.valid {
			t.Errorf("%s: valid() = %v, want %v", tc.name, got, tc.valid)
		}
		banks := tc.a.build()
		if len(banks) != tc.builds {
			t.Errorf("%s: build() returned %d banks, want %d", tc.name, len(banks), tc.builds)
			continue
		}
		if !tc.valid && banks != nil {
			t.Errorf("%s: build() = %v, want nil for invalid allocation", tc.name, banks)
		}
	}

	wantAlgs := []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512}
	defaults := pcrAllocation{}.build()
	for i, alg := range wantAlgs {
		b := defaults[i]
		if b.Alg != alg || b.Digest != tpmalg.DigestSize(alg) {
			t.Fatalf("default bank %d = alg 0x%x size %d, want 0x%x size %d", i, uint16(b.Alg), b.Digest, uint16(alg), tpmalg.DigestSize(alg))
		}
		for pcr := 0; pcr < pcrCount; pcr++ {
			want := pcrInit(pcr, b.Digest)
			if !bytes.Equal(b.Values[pcr], want) {
				t.Fatalf("default bank 0x%x PCR %d = %x, want %x", uint16(alg), pcr, b.Values[pcr], want)
			}
		}
	}

	shaOnly := pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA256)}}.build()
	if len(shaOnly) != 1 || shaOnly[0].Alg != tpm2.TPMAlgSHA256 {
		t.Fatalf("SHA-256-only build = %+v", shaOnly)
	}
	unordered := pcrAllocation{Banks: []uint16{uint16(tpm2.TPMAlgSHA512), uint16(tpm2.TPMAlgSHA256)}}.build()
	if unordered[0].Alg != tpm2.TPMAlgSHA256 || unordered[1].Alg != tpm2.TPMAlgSHA512 {
		t.Fatalf("unordered build = [0x%x 0x%x], want canonical SHA-256 then SHA-512", uint16(unordered[0].Alg), uint16(unordered[1].Alg))
	}
}

func pcrAllocAssertBanks(t *testing.T, s *TPM, want []tpm2.TPMAlgID) {
	t.Helper()
	if len(s.startup.pcr.banks) != len(want) {
		t.Fatalf("startup banks = %d, want %d", len(s.startup.pcr.banks), len(want))
	}
	for i, alg := range want {
		b := s.startup.pcr.banks[i]
		if b.Alg != alg || b.Digest != tpmalg.DigestSize(alg) {
			t.Fatalf("startup bank %d = 0x%x/%d, want 0x%x/%d", i, uint16(b.Alg), b.Digest, uint16(alg), tpmalg.DigestSize(alg))
		}
	}
}

func pcrAllocAssertAllocation(t *testing.T, s *TPM, want []uint16) {
	t.Helper()
	if len(s.device.allocation.Banks) != len(want) {
		t.Fatalf("persisted allocation banks = %x, want %x", s.device.allocation.Banks, want)
	}
	for i := range want {
		if s.device.allocation.Banks[i] != want[i] {
			t.Fatalf("persisted allocation banks = %x, want %x", s.device.allocation.Banks, want)
		}
	}
}

func TestPCRAllocateWireMergeAndResetActivation(t *testing.T) {
	s := pcrAllocOpen(t)
	all := []uint16{
		uint16(tpm2.TPMAlgSHA1), uint16(tpm2.TPMAlgSHA256),
		uint16(tpm2.TPMAlgSHA384), uint16(tpm2.TPMAlgSHA512),
	}
	pcrAllocAssertBanks(t, s, []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512})

	// Disable SHA-512 with a zero mask; all other banks are omitted and preserved.
	rc, body := pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocNone()}))
	if rc != 0 {
		t.Fatalf("PCR_Allocate disable SHA-512: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*(20+32+48))
	pcrAllocAssertAllocation(t, s, all[:3])
	// Allocation takes effect only on CLEAR reset, so startup still has four banks.
	pcrAllocAssertBanks(t, s, []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512})

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	pcrAllocAssertBanks(t, s, []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384})
	r, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRs, Property: 0, PropertyCount: 16}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	sel, err := r.CapabilityData.Data.AssignedPCR()
	if err != nil {
		t.Fatalf("AssignedPCR: %v", err)
	}
	if len(sel.PCRSelections) != 3 {
		t.Fatalf("GetCapability reported %d banks, want 3", len(sel.PCRSelections))
	}
	for i, one := range sel.PCRSelections {
		if one.Hash != []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384}[i] || !bytes.Equal(one.PCRSelect, []byte{0xff, 0xff, 0xff}) {
			t.Fatalf("reported bank %d = %+v", i, one)
		}
	}

	// Duplicate entries use the last mask; omitted SHA-256 preserves it.
	rc, body = pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(
		pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocNone()},
		pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocFull()},
		pcrAllocEntry{tpm2.TPMAlgSHA384, pcrAllocNone()},
	))
	if rc != 0 {
		t.Fatalf("PCR_Allocate duplicate: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*(20+32))
	pcrAllocAssertAllocation(t, s, []uint16{uint16(tpm2.TPMAlgSHA1), uint16(tpm2.TPMAlgSHA256)})

	// Re-enable SHA-512; SHA-384 remains removed because it was omitted.
	rc, body = pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocFull()}))
	if rc != 0 {
		t.Fatalf("PCR_Allocate re-enable SHA-512: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*(20+32+64))
	pcrAllocAssertAllocation(t, s, []uint16{uint16(tpm2.TPMAlgSHA1), uint16(tpm2.TPMAlgSHA256), uint16(tpm2.TPMAlgSHA512)})

	// Keep only the required SHA-256 bank.
	rc, body = pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(
		pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocNone()},
		pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocNone()},
	))
	if rc != 0 {
		t.Fatalf("PCR_Allocate SHA-256 only: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*32)
	pcrAllocAssertAllocation(t, s, []uint16{uint16(tpm2.TPMAlgSHA256)})
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset (SHA-256 only): %v", err)
	}
	pcrAllocAssertBanks(t, s, []tpm2.TPMAlgID{tpm2.TPMAlgSHA256})

	// An empty selection list changes nothing but still reports success and limits.
	rc, body = pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection())
	if rc != 0 {
		t.Fatalf("PCR_Allocate empty list: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*32)
	pcrAllocAssertAllocation(t, s, []uint16{uint16(tpm2.TPMAlgSHA256)})
}

func TestPCRAllocateRefusalsAreAtomic(t *testing.T) {
	s := pcrAllocOpen(t)
	rc, body := pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(
		pcrAllocEntry{tpm2.TPMAlgSHA384, pcrAllocNone()},
		pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocNone()},
	))
	if rc != 0 {
		t.Fatalf("setup PCR_Allocate: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*(20+32))
	saved := append([]uint16(nil), s.device.allocation.Banks...)
	savedStartup := len(s.startup.pcr.banks)

	cases := []struct {
		name   string
		handle tpm2.TPMHandle
		params []byte
		want   uint32
	}{
		{"wrong handle", tpm2.TPMRHOwner, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocFull()}), uint32(tpm2.TPMRCValue) | (1 << 8)},
		{"missing params", tpm2.TPMRHPlatform, nil, pcrAllocParam1(tpm2.TPMRCInsufficient)},
		{"truncated count", tpm2.TPMRHPlatform, []byte{0, 0}, pcrAllocParam1(tpm2.TPMRCInsufficient)},
		{"too many entries", tpm2.TPMRHPlatform, []byte{0, 0, 0, 5}, pcrAllocParam1(tpm2.TPMRCSize)},
		{"short mask", tpm2.TPMRHPlatform, []byte{0, 0, 0, 1, 0, 0x0b, 2, 0xff, 0xff}, pcrAllocParam1(tpm2.TPMRCValue)},
		{"long mask", tpm2.TPMRHPlatform, []byte{0, 0, 0, 1, 0, 0x0b, 4, 0, 0, 0, 0}, pcrAllocParam1(tpm2.TPMRCValue)},
		{"truncated mask", tpm2.TPMRHPlatform, []byte{0, 0, 0, 1, 0, 0x0b, 3, 0xff, 0xff}, pcrAllocParam1(tpm2.TPMRCInsufficient)},
		{"unsupported alg", tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgID(0x1234), pcrAllocFull()}), pcrAllocParam1(tpm2.TPMRCHash)},
		{"partial bank", tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA1, []byte{0xff, 0xff, 0xfe}}), uint32(tpm2.TPMRCPCR)},
		{"disable SHA-256", tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA256, pcrAllocNone()}), uint32(tpm2.TPMRCPCR)},
		{"disable all banks", tpm2.TPMRHPlatform, pcrAllocSelection(
			pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocNone()},
			pcrAllocEntry{tpm2.TPMAlgSHA256, pcrAllocNone()},
			pcrAllocEntry{tpm2.TPMAlgSHA384, pcrAllocNone()},
			pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocNone()},
		), uint32(tpm2.TPMRCPCR)},
		{"mixed valid and forbidden", tpm2.TPMRHPlatform, pcrAllocSelection(
			pcrAllocEntry{tpm2.TPMAlgSHA512, pcrAllocFull()},
			pcrAllocEntry{tpm2.TPMAlgSHA256, pcrAllocNone()},
		), uint32(tpm2.TPMRCPCR)},
		{"trailing parameter", tpm2.TPMRHPlatform, append(pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocFull()}), 0), uint32(tpm2.TPMRCSize)},
	}
	for _, tc := range cases {
		rc, body = pcrAllocCall(t, s, tc.handle, tc.params)
		if rc != tc.want || len(body) != 0 {
			t.Errorf("%s: rc=0x%x body=%x, want 0x%x and no body", tc.name, rc, body, tc.want)
		}
		if len(s.device.allocation.Banks) != len(saved) || len(s.startup.pcr.banks) != savedStartup {
			t.Fatalf("%s changed allocation or startup banks", tc.name)
		}
		for i := range saved {
			if s.device.allocation.Banks[i] != saved[i] {
				t.Fatalf("%s changed allocation to %x, want %x", tc.name, s.device.allocation.Banks, saved)
			}
		}
	}

	// A valid request still works after the refused ones.
	rc, body = pcrAllocCall(t, s, tpm2.TPMRHPlatform, pcrAllocSelection(pcrAllocEntry{tpm2.TPMAlgSHA1, pcrAllocFull()}))
	if rc != 0 {
		t.Fatalf("PCR_Allocate after refusals: rc=0x%x", rc)
	}
	pcrAllocWantResult(t, body, 24*(20+32))
	pcrAllocAssertAllocation(t, s, saved)
}
