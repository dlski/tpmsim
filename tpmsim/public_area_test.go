package tpmsim

import (
	"bytes"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

func TestPublicAreaRoundTrip(t *testing.T) {
	kem := mlkem768.EKTemplate().TPM2B()
	dsa := mldsa65.Template().TPM2B()
	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
		raw  []byte
	}{
		{"RSA", tpm2.TPMAlgRSA, tpm2.Marshal(tpm2.RSASRKTemplate)},
		{"ECC", tpm2.TPMAlgECC, tpm2.Marshal(tpm2.ECCSRKTemplate)},
		{"ML-KEM", mlkem768.Algorithm, kem.Bytes()},
		{"ML-DSA", mldsa65.Algorithm, dsa.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s TPM
			var w wire.Writer
			w.TPM2B(tc.raw)
			if tc.alg == mlkem768.Algorithm || tc.alg == mldsa65.Algorithm {
				if _, err := s.readPublic(wire.NewReader(w.Bytes())); rcOf(err) != wire.Format1(tpm2.TPMRCValue, 1, 2) {
					t.Fatalf("disabled family: %v", err)
				}
			}
			s.profile.families = keyFamilies{mlkem: true, mldsa: true}
			area, err := s.readPublic(wire.NewReader(w.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			clear(w.Bytes())
			if area.header.Type != tc.alg || !bytes.Equal(area.bytes(), tc.raw) {
				t.Fatal("decoded area lost its selector or original encoding")
			}
			if _, err := decodePublic(append(bytes.Clone(tc.raw), 0)); err == nil {
				t.Fatal("accepted trailing byte")
			}
		})
	}
}
