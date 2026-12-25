package refsim

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TestCommandInventory compares advertised codes, including the vendor bit.
// A shared code says nothing about supported parameter sets or command behavior.
func TestCommandInventory(t *testing.T) {
	device, err := tpmsim.NewBuilder().WithMLKEM().WithMLDSA().WithDigestCommands().WithPolicyExtensions().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	read := func(t *testing.T, tr transport.TPM) map[uint32]uint32 {
		t.Helper()
		words := commandAttributesReadAll(t, tr, 200)
		if total := variableNVInventoryProperty(t, tr, tpm2.TPMPTTotalCommands); uint32(len(words)) != total {
			t.Errorf("TPM_PT_TOTAL_COMMANDS=%d, listed %d", total, len(words))
		}
		return words
	}
	local := read(t, device.Transport())
	t.Logf("tpmsim (%d)=%x", len(local), slices.Sorted(maps.Keys(local)))

	gaps := documentedGaps(t, local)
	compare := func(t *testing.T, engine string, tr transport.TPM) {
		t.Helper()
		peer := read(t, tr)
		var added, omitted []uint32
		for cc := range peer {
			if _, ok := local[cc]; !ok {
				added = append(added, cc)
			}
		}
		for cc := range local {
			if _, ok := peer[cc]; !ok {
				omitted = append(omitted, cc)
			}
		}
		slices.Sort(added)
		slices.Sort(omitted)
		t.Logf("advertised=%d peer-only=%x tpmsim-only=%x", len(peer), added, omitted)

		mark := map[string]string{"platform": "P", "Microsoft": "M", "swtpm": "S", "wolfTPM": "W"}[engine]
		if mark == "" {
			t.Fatalf("no inventory column for %s", engine)
		}
		var wantAdded []uint32
		for cc, peers := range gaps {
			if strings.Contains(peers, mark) {
				wantAdded = append(wantAdded, cc)
			}
		}
		if engine == "Microsoft" {
			wantAdded = append(wantAdded, 0x20000000) // Vendor_TCG_Test
		}
		slices.Sort(wantAdded)
		wantOmitted := []uint32{0x19b, 0x19c, 0x1a5, 0x1a6, 0x1a7, 0x1a8}
		if engine == "wolfTPM" {
			wantOmitted = nil
		}
		if !slices.Equal(added, wantAdded) || !slices.Equal(omitted, wantOmitted) {
			t.Errorf("%s documents peer-only=%x tpmsim-only=%x, check the peer build and refresh the comparison", inventoryPath, wantAdded, wantOmitted)
		}
	}

	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) { compare(t, engine, stateEngine(t, engine)) })
	}
	if bin := os.Getenv("TPMSIM_FWTPM"); bin != "" {
		t.Run("wolfTPM", func(t *testing.T) { compare(t, "wolfTPM", startFWTPM(t, bin)) })
	}
}

const inventoryPath = "../docs/conformance/command-inventory.md"

// The Hex code and Peers columns describe the complement of the running
// device. Leave priority, prose and peer build labels to reviewers.
func documentedGaps(t *testing.T, local map[uint32]uint32) map[uint32]string {
	t.Helper()
	doc, err := os.ReadFile(inventoryPath)
	if err != nil {
		t.Fatal(err)
	}
	gaps := make(map[uint32]string)
	peerMarks := regexp.MustCompile(`^(M?S?W?|—)$`)
	for line := range strings.SplitSeq(string(doc), "\n") {
		columns := strings.SplitN(line, "|", 6)
		if len(columns) != 6 || columns[0] != "" {
			continue
		}
		code, peers := strings.TrimSpace(columns[1]), strings.TrimSpace(columns[4])
		if len(code) != 3 || code == "---" {
			continue
		}
		n, err := strconv.ParseUint(code, 16, 32)
		if err != nil || peers == "" || !peerMarks.MatchString(peers) {
			t.Fatalf("%s: malformed command code or peer marks in %q", inventoryPath, line)
		}
		cc := uint32(n)
		if _, duplicate := gaps[cc]; duplicate {
			t.Fatalf("%s: duplicate gap %#x", inventoryPath, cc)
		}
		gaps[cc] = peers
	}

	// Library v185 Part 2 §6.5.2, Table 12. Count aliases once and skip
	// unassigned and reserved values.
	for cc := uint32(0x11f); cc <= 0x1aa; cc++ {
		switch cc {
		case 0x123, 0x15a, 0x15f, 0x166, 0x175, 0x1a2:
			continue
		}
		_, implemented := local[cc]
		_, missing := gaps[cc]
		if implemented == missing {
			t.Errorf("%s: command %#x advertised=%t listed as missing=%t, want exactly one", inventoryPath, cc, implemented, missing)
		}
	}
	if len(local)+len(gaps) != 134 {
		t.Fatalf("%s: %d implemented + %d missing, want 134 standard codes", inventoryPath, len(local), len(gaps))
	}
	return gaps
}
