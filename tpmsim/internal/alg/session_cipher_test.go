package alg

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func testTPM2B(payload, trailing []byte) []byte {
	out := make([]byte, 2+len(payload)+len(trailing))
	binary.BigEndian.PutUint16(out[:2], uint16(len(payload)))
	copy(out[2:], payload)
	copy(out[2+len(payload):], trailing)
	return out
}

func TestCryptFirstParameterRoundTrip(t *testing.T) {
	hashes := []tpm2.TPMAlgID{
		tpm2.TPMAlgSHA1,
		tpm2.TPMAlgSHA256,
		tpm2.TPMAlgSHA384,
		tpm2.TPMAlgSHA512,
	}
	keyBits := []uint16{128, 192, 256}
	payloads := [][]byte{
		{0x00},
		{0xff},
		{0x00, 0x01, 0x02, 0x03, 0xfe, 0xff},
		bytes.Repeat([]byte{0xa5}, 15),
		make([]byte, 16),
		bytes.Repeat([]byte{0x5a}, 17),
		[]byte("the quick brown fox jumps over the lazy dog"),
	}
	sessionValue := []byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87}
	newer := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	older := []byte{0x06, 0x07, 0x08, 0x09}

	for _, hash := range hashes {
		for _, bits := range keyBits {
			for _, payload := range payloads {
				params := testTPM2B(payload, nil)
				want := append([]byte(nil), params...)
				svCopy := append([]byte(nil), sessionValue...)
				newerCopy := append([]byte(nil), newer...)
				olderCopy := append([]byte(nil), older...)

				encrypted, err := CryptFirstParameter(hash, bits, sessionValue, newer, older, params, true)
				if err != nil {
					t.Fatalf("encrypt hash=%#x bits=%d len=%d: %v", hash, bits, len(payload), err)
				}
				if !bytes.Equal(params, want) {
					t.Fatalf("encrypt modified params for hash=%#x bits=%d", hash, bits)
				}
				if !bytes.Equal(sessionValue, svCopy) || !bytes.Equal(newer, newerCopy) || !bytes.Equal(older, olderCopy) {
					t.Fatalf("encrypt modified session inputs for hash=%#x bits=%d", hash, bits)
				}
				if len(encrypted) != len(params) {
					t.Fatalf("encrypted length = %d, want %d", len(encrypted), len(params))
				}
				if !bytes.Equal(encrypted[:2], params[:2]) {
					t.Fatalf("encrypted size prefix = %x, want %x", encrypted[:2], params[:2])
				}

				encryptedCopy := append([]byte(nil), encrypted...)
				decrypted, err := CryptFirstParameter(hash, bits, sessionValue, newer, older, encrypted, false)
				if err != nil {
					t.Fatalf("decrypt hash=%#x bits=%d len=%d: %v", hash, bits, len(payload), err)
				}
				if !bytes.Equal(encrypted, encryptedCopy) {
					t.Fatalf("decrypt modified encrypted input for hash=%#x bits=%d", hash, bits)
				}
				if !bytes.Equal(decrypted, params) {
					t.Fatalf("round trip mismatch hash=%#x bits=%d payload=%x: got %x want %x", hash, bits, payload, decrypted, params)
				}
			}
		}
	}
}

func TestCryptFirstParameterPreservesTrailingBytes(t *testing.T) {
	payload := []byte{0x00, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	trailing := []byte{0x00, 0x03, 'n', 'o', 't', 0xfe, 0xed, 0xfa, 0xce}
	params := testTPM2B(payload, trailing)
	want := append([]byte(nil), params...)
	sessionValue := bytes.Repeat([]byte{0x3c}, 16)
	newer := []byte("newer-nonce")
	older := []byte("older-nonce")

	encrypted, err := CryptFirstParameter(tpm2.TPMAlgSHA256, 128, sessionValue, newer, older, params, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(params, want) {
		t.Fatal("encrypt modified input params")
	}
	if !bytes.Equal(encrypted[:2], params[:2]) {
		t.Fatalf("size prefix changed: got %x want %x", encrypted[:2], params[:2])
	}
	if !bytes.Equal(encrypted[2+len(payload):], trailing) {
		t.Fatalf("trailing bytes changed: got %x want %x", encrypted[2+len(payload):], trailing)
	}
	if bytes.Equal(encrypted[2:2+len(payload)], payload) {
		t.Fatal("payload was not encrypted")
	}

	decrypted, err := CryptFirstParameter(tpm2.TPMAlgSHA256, 128, sessionValue, newer, older, encrypted, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, params) {
		t.Fatalf("decrypted = %x, want %x", decrypted, params)
	}
}

func TestCryptFirstParameterZeroLength(t *testing.T) {
	sessionValue := []byte("session-value")
	newer := []byte("new")
	older := []byte("old")
	trailing := []byte{0xde, 0xad, 0xbe, 0xef}

	cases := []struct {
		name   string
		params []byte
	}{
		{name: "no trailing", params: testTPM2B(nil, nil)},
		{name: "with trailing", params: testTPM2B(nil, trailing)},
		{name: "zero bytes", params: []byte{0, 0, 0, 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := append([]byte(nil), tc.params...)
			for _, encrypt := range []bool{true, false} {
				out, err := CryptFirstParameter(tpm2.TPMAlgSHA256, 128, sessionValue, newer, older, tc.params, encrypt)
				if err != nil {
					t.Fatalf("encrypt=%v: %v", encrypt, err)
				}
				if !bytes.Equal(out, tc.params) {
					t.Fatalf("encrypt=%v: output %x, want %x", encrypt, out, tc.params)
				}
				if len(out) > 0 && &out[0] == &tc.params[0] {
					t.Fatalf("encrypt=%v: output aliases input", encrypt)
				}
				if !bytes.Equal(tc.params, want) {
					t.Fatalf("encrypt=%v: input modified", encrypt)
				}
			}
		})
	}
}

func TestCryptFirstParameterRejectsBadInput(t *testing.T) {
	sessionValue := []byte{1, 2, 3, 4}
	newer := []byte{5, 6, 7, 8}
	older := []byte{9, 10, 11, 12}
	validParams := testTPM2B([]byte("payload"), nil)

	cases := []struct {
		name   string
		hash   tpm2.TPMAlgID
		bits   uint16
		params []byte
	}{
		{name: "nil params", hash: tpm2.TPMAlgSHA256, bits: 128, params: nil},
		{name: "empty params", hash: tpm2.TPMAlgSHA256, bits: 128, params: []byte{}},
		{name: "one byte params", hash: tpm2.TPMAlgSHA256, bits: 128, params: []byte{0}},
		{name: "truncated payload", hash: tpm2.TPMAlgSHA256, bits: 128, params: []byte{0, 4, 1, 2, 3}},
		{name: "size says one missing", hash: tpm2.TPMAlgSHA256, bits: 128, params: []byte{0, 1}},
		{name: "unsupported hash zero", hash: tpm2.TPMAlgID(0), bits: 128, params: validParams},
		{name: "unsupported hash null", hash: tpm2.TPMAlgNull, bits: 128, params: validParams},
		{name: "unsupported hash unknown", hash: tpm2.TPMAlgID(0xffff), bits: 128, params: validParams},
		{name: "zero bits", hash: tpm2.TPMAlgSHA256, bits: 0, params: validParams},
		{name: "small bits", hash: tpm2.TPMAlgSHA256, bits: 64, params: validParams},
		{name: "non-byte bits", hash: tpm2.TPMAlgSHA256, bits: 127, params: validParams},
		{name: "non-byte bits above 128", hash: tpm2.TPMAlgSHA256, bits: 129, params: validParams},
		{name: "oversize bits", hash: tpm2.TPMAlgSHA256, bits: 512, params: validParams},
		{name: "bad bits with zero-length", hash: tpm2.TPMAlgSHA256, bits: 64, params: []byte{0, 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := append([]byte(nil), tc.params...)
			wantParams := append([]byte(nil), tc.params...)
			wantSV := append([]byte(nil), sessionValue...)
			wantNewer := append([]byte(nil), newer...)
			wantOlder := append([]byte(nil), older...)
			for _, encrypt := range []bool{true, false} {
				out, err := CryptFirstParameter(tc.hash, tc.bits, sessionValue, newer, older, params, encrypt)
				if err == nil {
					t.Fatalf("encrypt=%v: expected error, got output %x", encrypt, out)
				}
				if out != nil {
					t.Fatalf("encrypt=%v: expected nil output on error, got %x", encrypt, out)
				}
				if !bytes.Equal(params, wantParams) {
					t.Fatalf("encrypt=%v: input params modified", encrypt)
				}
				if !bytes.Equal(sessionValue, wantSV) || !bytes.Equal(newer, wantNewer) || !bytes.Equal(older, wantOlder) {
					t.Fatalf("encrypt=%v: session inputs modified", encrypt)
				}
			}
		})
	}
}

func TestCryptFirstParameterReturnsPrivateCopy(t *testing.T) {
	params := testTPM2B([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, []byte{0xaa, 0xbb, 0xcc})
	wantParams := append([]byte(nil), params...)
	sessionValue := []byte{0x11, 0x22, 0x33, 0x44}
	newer := []byte{0x55, 0x66, 0x77, 0x88}
	older := []byte{0x99, 0xaa, 0xbb, 0xcc}
	wantSV := append([]byte(nil), sessionValue...)
	wantNewer := append([]byte(nil), newer...)
	wantOlder := append([]byte(nil), older...)

	out, err := CryptFirstParameter(tpm2.TPMAlgSHA256, 128, sessionValue, newer, older, params, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || &out[0] == &params[0] {
		t.Fatal("output aliases input params")
	}
	for i := range out {
		out[i] ^= 0xff
	}
	if !bytes.Equal(params, wantParams) {
		t.Fatalf("mutating output changed input params: got %x want %x", params, wantParams)
	}
	if !bytes.Equal(sessionValue, wantSV) || !bytes.Equal(newer, wantNewer) || !bytes.Equal(older, wantOlder) {
		t.Fatal("function modified session inputs")
	}
}
