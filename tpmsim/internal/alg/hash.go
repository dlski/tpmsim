// Package alg implements the simulator’s supported hash algorithms and session parameter cipher.
package alg

import (
	"crypto"
	"hash"

	// The hash implementations must be linked in: crypto.Hash.New panics for an
	// algorithm whose package was not imported, and these four are the ones the
	// TPM advertises.
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/google/go-tpm/tpm2"
)

// Hash is the single description of one TPM hash algorithm: its TPM id and
// the standard-library hash it names. Digest sizes are derived from that
// implementation, so a size can never disagree with its algorithm, and there
// is no default for an unknown algorithm.
type Hash struct {
	ID     tpm2.TPMAlgID
	Crypto crypto.Hash
}

// hashAlgs lists the hash algorithms this TPM implements, in ascending id
// order.
var hashAlgs = []Hash{
	{tpm2.TPMAlgSHA1, crypto.SHA1},
	{tpm2.TPMAlgSHA256, crypto.SHA256},
	{tpm2.TPMAlgSHA384, crypto.SHA384},
	{tpm2.TPMAlgSHA512, crypto.SHA512},
}

// LookupHash returns the description of a TPM hash algorithm. An algorithm this
// TPM does not implement, or one the build did not link in, is rejected here,
// at the boundary, rather than silently replaced.
func LookupHash(id tpm2.TPMAlgID) (Hash, bool) {
	for _, h := range hashAlgs {
		if h.ID == id && h.Crypto.Available() {
			return h, true
		}
	}
	return Hash{}, false
}

// New returns a fresh hash state.
func (h Hash) New() hash.Hash { return h.Crypto.New() }

// Size returns the digest length, taken from the implementation.
func (h Hash) Size() int { return h.Crypto.Size() }

// Digest hashes data with h.
func (h Hash) Digest(data []byte) []byte {
	s := h.New()
	s.Write(data)
	return s.Sum(nil)
}

// Digest returns H_alg(data), or nil when alg is not implemented.
func Digest(alg tpm2.TPMAlgID, data []byte) []byte {
	h, ok := LookupHash(alg)
	if !ok {
		return nil
	}
	return h.Digest(data)
}

// DigestSize returns the digest length of alg, or 0 when it is not implemented.
func DigestSize(alg tpm2.TPMAlgID) int {
	h, ok := LookupHash(alg)
	if !ok {
		return 0
	}
	return h.Size()
}

// CryptoHash returns the crypto.Hash for a TPM hash algorithm.
func CryptoHash(alg tpm2.TPMAlgID) (crypto.Hash, bool) {
	h, ok := LookupHash(alg)
	if !ok {
		return 0, false
	}
	return h.Crypto, true
}
