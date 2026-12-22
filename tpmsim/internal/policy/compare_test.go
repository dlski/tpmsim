package policy

import (
	"github.com/google/go-tpm/tpm2"
	"testing"
)

func TestOperandRules(t *testing.T) {
	for _, tc := range []struct {
		op   tpm2.TPMEO
		a, b byte
		want bool
	}{
		{tpm2.TPMEOSignedGT, 0x7f, 0x80, true},
		{tpm2.TPMEOUnsignedGT, 0x7f, 0x80, false},
		{tpm2.TPMEOSignedLT, 0xff, 0x81, true},
		{tpm2.TPMEOBitSet, 0xb0, 0x90, true},
		{tpm2.TPMEOBitClear, 0xb0, 0x40, true},
		{tpm2.TPMEOBitClear, 0xb0, 0x50, false},
	} {
		if !ValidOperation(tc.op) || Compare(tc.op, []byte{tc.a}, []byte{tc.b}) != tc.want {
			t.Fatalf("bad comparison %+v", tc)
		}
	}
	if ValidOperation(0xffff) || Compare(0xffff, nil, nil) || Compare(tpm2.TPMEOBitSet, []byte{1}, nil) {
		t.Fatal("accepted invalid operation or mismatched mask")
	}
}
