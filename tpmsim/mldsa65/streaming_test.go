package mldsa65_test

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha3"
	"io"
	"strings"
	"testing"
)

// RFC 9881, ExternalMu-ML-DSA.Prehash. Only the test oracle retains a
// complete short message. The stream here generates a byte at a time by index.
func resumedMu(t testing.TB, pk *mldsa.PublicKey, context string, size int) ([]byte, int) {
	t.Helper()
	h := sha3.NewSHAKE256()
	h.Write(sha3.SumSHAKE256(pk.Bytes(), 64))
	h.Write([]byte{0, byte(len(context))})
	h.Write([]byte(context))

	var chunk [1024]byte
	write := func(start, end int) {
		for start < end {
			n := min(len(chunk), end-start)
			for i := range n {
				chunk[i] = byte(start + i)
			}
			h.Write(chunk[:n])
			start += n
		}
	}
	write(0, size/2)
	saved, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	h = sha3.NewSHAKE256()
	if err := h.UnmarshalBinary(saved); err != nil {
		t.Fatal(err)
	}
	write(size/2, size)
	mu := make([]byte, 64)
	if _, err := io.ReadFull(h, mu); err != nil {
		t.Fatal(err)
	}
	return mu, len(saved)
}

func TestMLDSAStreamingBoundary(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	for _, size := range []int{0, 1, 1024, 1025} {
		msg := make([]byte, size)
		for i := range msg {
			msg[i] = byte(i)
		}
		for _, context := range []string{"", "tpm\x00sequence", strings.Repeat("x", 255)} {
			opts := &mldsa.Options{Context: context}
			mu, saved := resumedMu(t, pk, context, size)
			t.Logf("message=%d context=%d SHAKE state=%d", size, len(context), saved)
			if _, err := sk.Sign(nil, mu[:63], crypto.MLDSAMu); err == nil {
				t.Fatal("accepted short representative")
			}
			sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pk, msg, sig, opts); err != nil {
				t.Fatal(err)
			}
			// Verify treats its input as a message even when it is exactly 64 bytes.
			if mldsa.Verify(pk, mu, sig, opts) == nil {
				t.Fatal("verified representative as message")
			}
			if mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: "different"}) == nil {
				t.Fatal("verified changed context")
			}
			if size > 0 {
				changed := bytes.Clone(msg)
				changed[size-1] ^= 1
				if mldsa.Verify(pk, changed, sig, opts) == nil {
					t.Fatal("verified changed message")
				}
			}
			sig[0] ^= 1
			if mldsa.Verify(pk, msg, sig, opts) == nil {
				t.Fatal("verified changed signature")
			}
		}
	}
}

func BenchmarkMLDSAStreamingSign(b *testing.B) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatal(err)
	}
	pk := sk.PublicKey()
	for _, tc := range []struct {
		name string
		size int
	}{
		{"1KiB", 1024}, {"64MiB", 64 << 20},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			var saved int
			for b.Loop() {
				var mu []byte
				mu, saved = resumedMu(b, pk, "tpm", tc.size)
				if _, err := sk.Sign(nil, mu, crypto.MLDSAMu); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(saved), "B/state")
		})
	}
}
