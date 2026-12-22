package alg

import (
	"bytes"
	"crypto/hmac"
	"testing"
)

func TestHMACStatesMatchStandardLibrary(t *testing.T) {
	for _, h := range hashAlgs {
		size := h.New().BlockSize()
		for _, n := range []int{0, 1, size - 1, size, size + 1, 2 * size} {
			key := bytes.Repeat([]byte{0xa5}, n)
			want := hmac.New(h.New, key)
			inner, outer := h.HMACStates(key)
			for _, chunk := range [][]byte{nil, []byte("fragment"), bytes.Repeat([]byte{0x5a}, size+9)} {
				want.Write(chunk)
				inner.Write(chunk)
			}
			outer.Write(inner.Sum(nil))
			if !hmac.Equal(outer.Sum(nil), want.Sum(nil)) {
				t.Errorf("algorithm %#x, key length %d", h.ID, n)
			}
		}
	}
}
