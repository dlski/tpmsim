package mldsa65_test

import (
	"bytes"
	"crypto/mldsa"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func TestMLDSAWire(t *testing.T) {
	p := mldsa65.Template()
	p.AuthPolicy = bytes.Repeat([]byte{1}, 48)
	p.Unique = bytes.Repeat([]byte{2}, 1952)
	b := p.TPM2B()
	src := b.Bytes()
	for i := range src {
		if _, err := mldsa65.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](src[:i])); err == nil {
			t.Fatalf("truncation at %d", i)
		}
	}
	parsed, err := mldsa65.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	clear(src)
	if !bytes.Equal(parsed.AuthPolicy, p.AuthPolicy) || !bytes.Equal(parsed.Unique, p.Unique) {
		t.Fatal("borrowed input")
	}
	var w wire.Writer
	w.TPM2B([]byte("statement"))
	w.U16(uint16(mldsa65.Algorithm))
	w.TPM2B(make([]byte, mldsa.MLDSA65().SignatureSize()))
	raw := w.Bytes()
	if _, _, err := mldsa65.ParseAttestation(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{raw[:1], raw[:len(raw)-1], append(bytes.Clone(raw), 0), bytes.Replace(raw, []byte{0, 0xa1}, []byte{0, 0xa2}, 1)} {
		if _, _, err := mldsa65.ParseAttestation(bad); err == nil {
			t.Fatal("accepted malformed signature")
		}
	}
}

func FuzzPublic(f *testing.F) {
	b := mldsa65.Template().TPM2B()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := mldsa65.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](raw))
		if err == nil {
			packed := p.TPM2B()
			if !bytes.Equal(raw, packed.Bytes()) {
				t.Fatal("changed public encoding")
			}
		}
		_, _, _ = mldsa65.ParseAttestation(raw)
	})
}
