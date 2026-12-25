package conformance_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// These are the same seeded ECC primary and empty PCR selection on the
// platform configurations. EK selection is deliberately identical.
func TestDeviceProfileCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		kem, digestCommands             bool
		revision, index, commands, size uint32
		primary, creation               string
	}{
		{"platform", false, false, 159, 2048, 98, 55,
			"000b41a6736e65e72b5d2becc3b3d46a75195178258144db2227f6faa164654e3163",
			"5da041bac0ee3135aebb0cadfba497c6a1877fae832dd3d1f8f7a871b825e854"},
		{"Digest", false, true, 185, 2048, 100, 55,
			"000b41a6736e65e72b5d2becc3b3d46a75195178258144db2227f6faa164654e3163",
			"5da041bac0ee3135aebb0cadfba497c6a1877fae832dd3d1f8f7a871b825e854"},
		{"ML-KEM", true, false, 185, 8500, 100, 23,
			"000bd5d928f4789cd1a4fc8c6e1236b8997e233f7b3bb7d5e22a1882fbf493ba5f96",
			"7cff82807f272aee96046f9a8dbece9e63e04694b5b784e2058289dc9a58fbe0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			platform := tpmsim.DefaultProfile().WithPlatformCommands()
			b := tpmsim.NewBuilder().Inspect().With(tpmsim.WithSeed([]byte("repeatable profile comparison")), tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}), tpmsim.WithStatePath(path))
			other := tpmsim.NewBuilder().Profile(platform).With(tpmsim.WithStatePath(path))
			if tc.kem {
				b.WithMLKEM()
			} else {
				other.WithMLKEM()
			}
			if tc.digestCommands {
				b.WithDigestCommands()
			}
			b.Profile(platform)
			for i := 0; i < 2; i++ {
				d, err := b.Open()
				if err != nil {
					t.Fatal(err)
				}
				snap, err := d.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				lim := snap.Instance.Limits
				if snap.Instance.Profile.DigestCommands != tc.digestCommands || snap.Instance.Profile.MLKEM != tc.kem || len(snap.Persistent.EKs) != 1 || uint32(lim.NVIndexMax) != tc.index || lim.MaxResponseSize != 4096 || lim.MaxCommandSize != 4096 || lim.MaxContextSize != 4086 {
					t.Fatal("unexpected profile or limits", lim)
				}
				for id, want := range map[uint32]uint32{0x102: tc.revision, 0x117: tc.index, 0x11e: 4096, 0x11f: 4096, 0x121: 4086, 0x122: 4086, 0x129: tc.commands, 0x12c: 1024} {
					if got := tpmPropertyValue(t, d, id); got != want {
						t.Fatalf("property %#x = %d, want %d", id, got, want)
					}
				}
				p := createPrimary(t, d.Transport(), tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
				if fmt.Sprintf("%x", p.Name.Buffer) != tc.primary || fmt.Sprintf("%x", p.CreationHash.Buffer) != tc.creation || uint32(len(p.CreationData.Bytes())) != tc.size {
					t.Fatal("ECC identity or creation encoding changed")
				}
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := other.Open(); !errors.Is(err, tpmsim.ErrState) {
					t.Fatal("incompatible image", err)
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("failed Open changed state file", err)
				}
			}
		})
	}
}
