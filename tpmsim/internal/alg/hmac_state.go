package alg

import "hash"

// HMACStates initializes the two standard Go hash states in RFC 2104 §2.
// TPM2_ContextSave needs both to resume HMAC_Start without keeping the
// input stream or the key object. crypto/hmac does not export its running
// state. Use crypto/hmac directly for every non-resumable operation.
//
// Both states are sensitive. Only serialize them inside a protected context.
func (h Hash) HMACStates(key []byte) (inner, outer hash.Hash) {
	inner, outer = h.New(), h.New()
	block := make([]byte, inner.BlockSize())
	if len(key) > len(block) {
		key = h.Digest(key)
	}
	for _, pad := range []struct {
		state hash.Hash
		value byte
	}{{inner, 0x36}, {outer, 0x5c}} {
		clear(block)
		copy(block, key)
		for i := range block {
			block[i] ^= pad.value
		}
		pad.state.Write(block)
	}
	clear(block)
	return inner, outer
}
