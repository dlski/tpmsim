package tpmsim

import "github.com/dlski/tpmsim/tpmsim/internal/keygen"

// DeriveKey reproduces a seeded test key given a label and key kind.
// Supported kinds are P-256, P-384, P-521, Ed25519, X25519, RSA-2048,
// RSA-3072 and RSA-4096. Anyone with the inputs can recover the same key.
// Use only for synthetic fixtures.
func DeriveKey(seed []byte, label, kind string) (any, error) {
	return keygen.DeriveKey(seed, label, kind)
}
