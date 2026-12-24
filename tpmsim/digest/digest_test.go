package digest

import (
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

type reply []byte

func (p reply) Send([]byte) ([]byte, error) {
	frame := binary.BigEndian.AppendUint32([]byte{0x80, 1}, uint32(10+len(p)))
	frame = binary.BigEndian.AppendUint32(frame, 0)
	return append(frame, p...), nil
}

func TestVerifyTicketShape(t *testing.T) {
	key := tpm2.NamedHandle{}
	sig := tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256})}
	sum := make([]byte, 32)
	null := reply{0x80, 0x27, 0x40, 0, 0, 7, 0, 0xb, 0, 0}
	if _, err := Verify(null, key, sum, sig); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []reply{
		null[:9], append(null, 0),
		{0x80, 0x22, 0x40, 0, 0, 7, 0, 0xb, 0, 0},
		{0x80, 0x27, 0x40, 0, 0, 7, 0, 0xc, 0, 0},
		{0x80, 0x27, 0x40, 0, 0, 1, 0, 0xb, 0, 0},
		{0x80, 0x27, 0x40, 0, 0, 7, 0, 0xb, 0, 1, 1},
	} {
		if _, err := Verify(bad, key, sum, sig); err == nil {
			t.Errorf("accepted malformed ticket %x", bad)
		}
	}
	sig.SigAlg = tpm2.TPMAlgRSASSA
	if _, err := Verify(null, key, sum, sig); err != errSignature {
		t.Fatalf("inconsistent union: %v", err)
	}
}
