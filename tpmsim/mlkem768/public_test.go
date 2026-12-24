package mlkem768_test

import (
	"bytes"
	"crypto/mlkem"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

func TestPublicBoundaries(t *testing.T) {
	for _, template := range []mlkem768.Public{mlkem768.Template(), mlkem768.EKTemplate()} {
		template.Unique = bytes.Repeat([]byte{1}, mlkem.EncapsulationKeySize768)
		wire := template.TPM2B()
		raw := wire.Bytes()
		for i := range raw {
			if _, err := mlkem768.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](raw[:i])); err == nil {
				t.Fatalf("accepted truncation at byte %d", i)
			}
		}
		if _, err := mlkem768.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](append(bytes.Clone(raw), 0))); err == nil {
			t.Fatal("accepted trailing byte")
		}
		got, err := mlkem768.Parse(wire)
		if err != nil {
			t.Fatal(err)
		}
		clear(raw)
		if !bytes.Equal(got.Unique, template.Unique) || !bytes.Equal(got.AuthPolicy, template.AuthPolicy) {
			t.Fatal("decoded public area aliases transport buffer")
		}
	}
}

func FuzzPublic(f *testing.F) {
	for _, template := range []mlkem768.Public{mlkem768.Template(), mlkem768.EKTemplate()} {
		wire := template.TPM2B()
		f.Add(wire.Bytes())
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := mlkem768.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](raw))
		if err != nil {
			return
		}
		packed := p.TPM2B()
		if !bytes.Equal(raw, packed.Bytes()) {
			t.Fatal("public area changed on round trip")
		}
	})
}
