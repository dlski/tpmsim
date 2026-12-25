package tpmaudit

import (
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func TestFallbackNamesMatchDevice(t *testing.T) {
	for _, tc := range []struct {
		name  string
		b     *tpmsim.Builder
		count int
	}{
		{"enrollment", tpmsim.NewBuilder(), 24},
		{"platform", tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()), 98},
		{"kem", tpmsim.NewBuilder().WithMLKEM(), 100},
		{"dsa", tpmsim.NewBuilder().WithMLDSA(), 98},
		{"digest", tpmsim.NewBuilder().WithDigestCommands(), 100},
		{"kem-dsa", tpmsim.NewBuilder().WithMLKEM().WithMLDSA(), 100},
		{"digest-dsa", tpmsim.NewBuilder().WithDigestCommands().WithMLDSA(), 100},
		{"digest-kem", tpmsim.NewBuilder().WithDigestCommands().WithMLKEM(), 102},
		{"policy", tpmsim.NewBuilder().WithPolicyExtensions(), 100},
		{"all", tpmsim.NewBuilder().WithMLKEM().WithMLDSA().WithDigestCommands().WithPolicyExtensions(), len(commandReferences)},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFallbackNames(t, tc.b, tc.count) })
	}
}

func checkFallbackNames(t *testing.T, b *tpmsim.Builder, count int) {
	d, err := b.Trace(1).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	result, err := (tpm2.GetCapability{Capability: tpm2.TPMCapCommands, PropertyCount: 256}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	list, err := result.CapabilityData.Data.Command()
	if err != nil {
		t.Fatal(err)
	}
	if result.MoreData || len(list.CommandAttributes) != count {
		t.Fatal("viewer command inventory differs from the simulator")
	}
	for _, attr := range list.CommandAttributes {
		code := uint32(attr.CommandIndex)
		// The invalid tag records the canonical name before any action runs.
		frame := binary.BigEndian.AppendUint32([]byte{0, 0, 0, 0, 0, 10}, code)
		if _, err := tr.Send(frame); err != nil {
			t.Fatal(err)
		}
		_, page, err := d.Capture(1)
		if err != nil || len(page.Records) != 1 {
			t.Fatalf("capture: %v", err)
		}
		name := page.Records[0].CommandName
		for _, raw := range []string{"", "TPM_CC_0x00000000"} {
			ev := projectEvent(inspect.Record{Command: code, CommandName: raw, Kind: inspect.RecordCommand})
			if ev.Name != name || ev.Reference == nil || ev.Reference.code != code {
				t.Errorf("%#x: projected %q with reference %v, want %q", code, ev.Name, ev.Reference, name)
			}
		}
	}
}
