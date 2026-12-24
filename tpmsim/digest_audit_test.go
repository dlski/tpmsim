package tpmsim

import (
	"errors"
	"slices"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/google/go-tpm/tpm2"
)

func TestDigestCommandAuditImage(t *testing.T) {
	b := NewBuilder().Profile(DefaultProfile().WithPlatformCommands())
	original, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	image, err := original.State()
	original.Close()
	if err != nil {
		t.Fatal(err)
	}
	d, err := b.WithDigestCommands().With(WithState(image)).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	codes := []tpm2.TPMCC{digest.CCVerifyDigestSignature, digest.CCSignDigest}
	if rc := commandAuditSet(t, d, tpm2.TPMRHOwner, tpm2.TPMAlgNull, codes, nil); rc != 0 {
		t.Fatalf("set audit selection: %#x", rc)
	}
	saved, err := d.State()
	if err != nil {
		t.Fatal(err)
	}
	plain := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).With(WithState(saved))
	if unexpected, err := plain.Open(); !errors.Is(err, ErrState) {
		if unexpected != nil {
			unexpected.Close()
		}
		t.Fatalf("incompatible audit selection: %v", err)
	}
	restored, err := plain.WithDigestCommands().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	got, more := commandAuditCapability(t, restored, uint32(digest.CCVerifyDigestSignature), 2)
	if more || !slices.Equal(got, codes) {
		t.Fatalf("restored audit commands %v, more %v", got, more)
	}
}
