package refsim

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// compareFixedProperties checks the entire response. Each device must report
// its own inventory. The other fixed properties use the same test vendor.
func compareFixedProperties(ref, got []byte) error {
	// Response header, moreData, capability selector and list count.
	const prefix = 10 + 1 + 4 + 4
	if len(ref) < prefix || len(ref) != len(got) || !bytes.Equal(ref[:prefix], got[:prefix]) {
		return fmt.Errorf("different or short fixed-property headers")
	}
	read := binary.BigEndian.Uint32
	if read(ref[2:]) != uint32(len(ref)) || read(ref[6:]) != 0 || read(ref[11:]) != uint32(tpm2.TPMCapTPMProperties) ||
		(len(ref)-prefix)%8 != 0 || int(read(ref[15:])) != (len(ref)-prefix)/8 {
		return fmt.Errorf("invalid fixed-property response")
	}
	counts := map[tpm2.TPMPT][2]uint32{
		tpm2.TPMPTTotalCommands:   {114, 24},
		tpm2.TPMPTLibraryCommands: {113, 24},
		tpm2.TPMPTVendorCommands:  {1, 0},
	}
	seen := make(map[tpm2.TPMPT]bool)
	for off := prefix; off < len(ref); off += 8 {
		id := tpm2.TPMPT(read(ref[off:]))
		if seen[id] || id != tpm2.TPMPT(read(got[off:])) {
			return fmt.Errorf("duplicate or different property at byte %d", off)
		}
		seen[id] = true
		a, b := read(ref[off+4:]), read(got[off+4:])
		if pair, ok := counts[id]; ok {
			if a != pair[0] || b != pair[1] {
				return fmt.Errorf("command count %#x: reference %d, tpmsim %d, want %d/%d", id, a, b, pair[0], pair[1])
			}
		} else if a != b {
			return fmt.Errorf("property %#x: reference %#x, tpmsim %#x", id, a, b)
		}
	}
	for id := range counts {
		if !seen[id] {
			return fmt.Errorf("missing command count %#x", id)
		}
	}
	return nil
}

func TestFixedPropertyComparison(t *testing.T) {
	frame := func(total, library, vendor uint32) []byte {
		b := make([]byte, 19)
		binary.BigEndian.PutUint16(b, uint16(tpm2.TPMSTNoSessions))
		binary.BigEndian.PutUint32(b[11:], uint32(tpm2.TPMCapTPMProperties))
		binary.BigEndian.PutUint32(b[15:], 4)
		for _, p := range [][2]uint32{{0x100, 7}, {0x129, total}, {0x12a, library}, {0x12b, vendor}} {
			b = binary.BigEndian.AppendUint32(b, p[0])
			b = binary.BigEndian.AppendUint32(b, p[1])
		}
		binary.BigEndian.PutUint32(b[2:], uint32(len(b)))
		return b
	}
	ref, dev := frame(114, 113, 1), frame(24, 24, 0)
	if err := compareFixedProperties(ref, dev); err != nil {
		t.Fatal(err)
	}
	for i := range dev {
		changed := bytes.Clone(dev)
		changed[i] ^= 1
		if compareFixedProperties(ref, changed) == nil {
			t.Fatalf("missed change at byte %d", i)
		}
	}
	if compareFixedProperties(frame(113, 113, 0), dev) == nil {
		t.Fatal("missed changed reference inventory")
	}
}
