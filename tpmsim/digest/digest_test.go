package digest

import (
	"bytes"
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

type capture struct{ request []byte }

func (c *capture) Send(request []byte) ([]byte, error) {
	c.request = bytes.Clone(request)
	return reply(nil).Send(request)
}

func TestVerifyTicketShape(t *testing.T) {
	key := tpm2.NamedHandle{}
	sig := tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256})}
	sum := make([]byte, 32)
	null := reply{0x80, 0x27, 0x40, 0, 0, 7, 0, 0xb, 0, 0}
	short := reply{0x80, 0x27, 0x40, 0, 0, 7, 0, 0}
	for _, form := range []reply{short, null} {
		ticket, err := Verify(form, key, sum, sig)
		if err != nil || ticket.Hierarchy != tpm2.TPMRHNull || len(ticket.HMAC) != 0 {
			t.Fatalf("NULL ticket %x: %v", form, err)
		}
		var c capture
		if err := ticket.Authorize(&c, 0x03000000, nil, nil, tpm2.TPM2BName{}); err != nil {
			t.Fatal(err)
		}
		// Header, policy handle and three empty TPM2B fields precede the ticket.
		const start = 10 + 4 + 3*2
		if len(c.request) < start || !bytes.Equal(c.request[start:], form) {
			t.Fatalf("lost ticket encoding %x", form)
		}
	}
	for _, bad := range []reply{
		short[:7], append(short, 0), append(short, 0, 0),
		{0x80, 0x27, 0x40, 0, 0, 0xa, 0, 0xb, 0, 1, 1},
		{0x80, 0x27, 0x40, 0, 0, 1, 0, 1, 1},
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
	sig.Signature = tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureRSA{})
	if _, err := Verify(null, key, sum, sig); err != errSignature {
		t.Fatalf("wrong concrete union: %v", err)
	}
	sig.SigAlg = tpm2.TPMAlgRSASSA
	if _, err := Verify(null, key, sum, sig); err != errSignature {
		t.Fatalf("inconsistent union: %v", err)
	}
}
