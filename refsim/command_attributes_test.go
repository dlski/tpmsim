package refsim

import (
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Compare the raw TPMA_CC words so no flags are dropped during decoding.
func commandAttributesFrame(property, count uint32) []byte {
	cmd := make([]byte, 22)
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(tpm2.TPMCCGetCapability))
	binary.BigEndian.PutUint32(cmd[10:14], uint32(tpm2.TPMCapCommands))
	binary.BigEndian.PutUint32(cmd[14:18], property)
	binary.BigEndian.PutUint32(cmd[18:22], count)
	return cmd
}

func commandAttributesPage(t *testing.T, tr transport.TPM, property, count uint32) ([]uint32, bool) {
	t.Helper()
	resp, err := tr.Send(commandAttributesFrame(property, count))
	if err != nil {
		t.Fatalf("GetCapability(COMMANDS, property 0x%x, count %d): %v", property, count, err)
	}
	if len(resp) < 10 {
		t.Fatalf("GetCapability response has %d bytes: %x", len(resp), resp)
	}
	if size := binary.BigEndian.Uint32(resp[2:6]); int(size) != len(resp) {
		t.Fatalf("GetCapability response size %d, have %d bytes: %x", size, len(resp), resp)
	}
	if rc := binary.BigEndian.Uint32(resp[6:10]); rc != 0 {
		t.Fatalf("GetCapability rc=0x%x body=%x", rc, resp[10:])
	}
	body := resp[10:]
	if len(body) < 9 {
		t.Fatalf("GetCapability response parameters too short: %x", body)
	}
	if body[0] > 1 {
		t.Fatalf("GetCapability MoreData byte is %d, want 0 or 1", body[0])
	}
	if capID := binary.BigEndian.Uint32(body[1:5]); capID != uint32(tpm2.TPMCapCommands) {
		t.Fatalf("GetCapability capability=%#x, want TPM_CAP_COMMANDS", capID)
	}
	n := binary.BigEndian.Uint32(body[5:9])
	if uint64(len(body)) != 9+4*uint64(n) {
		t.Fatalf("GetCapability command list length %d does not match %d bytes", n, len(body))
	}
	if n > count {
		t.Fatalf("GetCapability returned %d commands for count %d", n, count)
	}
	attrs := make([]uint32, n)
	for i := range attrs {
		attrs[i] = binary.BigEndian.Uint32(body[9+4*i:])
	}
	return attrs, body[0] == 1
}

// A command code contains the vendor bit and the low 16-bit index. Use
// both for pagination, even if a vendor-only page follows the standard set.
func commandAttributesReadAll(t *testing.T, tr transport.TPM, count uint32) map[uint32]uint32 {
	t.Helper()
	const vendor = 1 << 29
	words := make(map[uint32]uint32)
	var property uint32
	for {
		attrs, more := commandAttributesPage(t, tr, property, count)
		next := property
		for _, attr := range attrs {
			code := attr & (vendor | 0xffff)
			if _, dup := words[code]; dup {
				t.Fatalf("duplicate command %#x", code)
			}
			if code < property {
				t.Fatalf("command %#x below requested property %#x", code, property)
			}
			words[code] = attr
			next = max(next, code+1)
		}
		if !more {
			return words
		}
		if next <= property || next > vendor|0xffff {
			t.Fatalf("no next command page after property %#x", property)
		}
		property = next
	}
}

func TestCommandAttributeParity(t *testing.T) {
	// Small pages exercise the inclusive start property. Reference-only
	// commands are allowed. Every platform word must match in full.
	// A -run filter may select just one reference. Always build its baseline.
	platformWords := commandAttributesReadAll(t, stateEngine(t, "platform"), 7)
	if len(platformWords) != 96 {
		t.Fatalf("platform advertised %d commands, want 96", len(platformWords))
	}
	for _, engine := range stateEngines() {
		if engine == "platform" {
			continue
		}
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			words := commandAttributesReadAll(t, tr, 7)
			for index, want := range platformWords {
				got, ok := words[index]
				if !ok {
					t.Errorf("%s command index 0x%04x missing (platform word 0x%08x)", engine, index, want)
					continue
				}
				if got != want {
					t.Errorf("%s command index 0x%04x word 0x%08x, want platform word 0x%08x", engine, index, got, want)
				}
			}
			t.Logf("%s advertised %d command words, compared %d platform words", engine, len(words), len(platformWords))
		})
	}
}
