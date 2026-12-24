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

func TestTicketSelectors(t *testing.T) {
	// Use a hash outside the simulator's registry to exercise the client
	// independently of which algorithms our device can perform.
	const alg = tpm2.TPMAlgSHA3384
	sig := tpm2.TPMTSignature{
		SigAlg:    tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{Hash: alg}),
	}
	for _, h := range []tpm2.TPMHandle{
		tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform,
		tpm2.TPMRHFWOwner, tpm2.TPMRHFWEndorsement, tpm2.TPMRHFWPlatform, tpm2.TPMRHFWNull,
		0x40010000, 0x4001ffff, 0x40020000, 0x40030000, 0x40040000, 0x4004ffff,
	} {
		raw := binary.BigEndian.AppendUint32([]byte{0x80, 0x27}, uint32(h))
		raw = binary.BigEndian.AppendUint16(raw, uint16(alg))
		raw = append(raw, 0, 1, 0x55)
		ticket, err := Verify(reply(raw), tpm2.NamedHandle{}, make([]byte, 48), sig)
		if err != nil {
			t.Fatalf("Verify hierarchy %#x: %v", h, err)
		}
		var c capture
		err = ticket.Authorize(&c, 0x03000000, nil, nil, tpm2.TPM2BName{})
		if err != nil || !bytes.HasSuffix(c.request, raw) {
			t.Errorf("Authorize lost hierarchy %#x or hash %#x: %v", h, alg, err)
		}
	}
	for _, h := range []tpm2.TPMHandle{tpm2.TPMRHLockout, 0x4000013f, 0x40000144, 0x4000ffff, 0x40050000} {
		ticket := Ticket{Hierarchy: h, Hash: alg, HMAC: []byte{1}}
		var c capture
		if err := ticket.Authorize(&c, 0, nil, nil, tpm2.TPM2BName{}); err != errTicket || c.request != nil {
			t.Errorf("invalid hierarchy %#x: %v", h, err)
		}
	}
}

func TestRejectNonHashSelectorsBeforeSend(t *testing.T) {
	for _, alg := range []tpm2.TPMAlgID{0, tpm2.TPMAlgNull, tpm2.TPMAlgRSA, tpm2.TPMAlgSHAKE256, 0xffff} {
		for _, sig := range []tpm2.TPMTSignature{
			{SigAlg: tpm2.TPMAlgRSASSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA, &tpm2.TPMSSignatureRSA{Hash: alg})},
			{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{Hash: alg})},
		} {
			var c capture
			if _, err := Verify(&c, tpm2.NamedHandle{}, nil, sig); err != errSignature || c.request != nil {
				t.Errorf("signature %#x with hash %#x: %v", sig.SigAlg, alg, err)
			}
		}
		for _, ticket := range []Ticket{
			{Hierarchy: tpm2.TPMRHOwner, Hash: alg, HMAC: []byte{1}},
			{Hierarchy: tpm2.TPMRHNull, Hash: alg},
		} {
			if ticket.Hierarchy == tpm2.TPMRHNull && alg == 0 {
				continue // Short NULL ticket, covered by TestVerifyTicketShape.
			}
			var c capture
			if err := ticket.Authorize(&c, 0, nil, nil, tpm2.TPM2BName{}); err != errTicket || c.request != nil {
				t.Errorf("ticket hierarchy %#x with hash %#x: %v", ticket.Hierarchy, alg, err)
			}
		}
	}
}
