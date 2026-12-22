// Package keygen derives reproducible keys for synthetic TPM devices.
package keygen

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	randv2 "math/rand/v2"
)

// DeriveKey derives a private key of the named kind from seed and label, using
// the original harness/v1 domain for seeded fixture compatibility. It is deterministic
// across platforms for the same seed, label and kind. kind is one of "P-256",
// "P-384", "P-521", "Ed25519", "X25519", "RSA-2048", "RSA-3072" or "RSA-4096".
func DeriveKey(seed []byte, label, kind string) (any, error) {
	k, err := Seed(seed, label)
	if err != nil {
		return nil, err
	}
	var key [32]byte
	copy(key[:], k)
	s := randv2.NewChaCha8(key)

	switch kind {
	case "P-256":
		return deriveECDSA(s, elliptic.P256(), 256)
	case "P-384":
		return deriveECDSA(s, elliptic.P384(), 384)
	case "P-521":
		return deriveECDSA(s, elliptic.P521(), 521)
	case "Ed25519":
		var b [32]byte
		readFull(s, b[:])
		return ed25519.NewKeyFromSeed(b[:]), nil
	case "X25519":
		var b [32]byte
		readFull(s, b[:])
		return ecdh.X25519().NewPrivateKey(b[:])
	case "RSA-2048":
		return deriveRSA(s, 2048)
	case "RSA-3072":
		return deriveRSA(s, 3072)
	case "RSA-4096":
		return deriveRSA(s, 4096)
	}
	return nil, errUnknownKind(kind)
}

// Seed returns the 32-byte input to the deterministic key stream.
func Seed(seed []byte, label string) ([]byte, error) {
	return hkdf.Key(sha256.New, seed, nil, "harness/v1 "+label, 32)
}

func readFull(s *randv2.ChaCha8, b []byte) {
	if _, err := s.Read(b); err != nil {
		panic("tpmsim: chacha8 read: " + err.Error())
	}
}

func deriveECDSA(s *randv2.ChaCha8, curve elliptic.Curve, bits int) (*ecdsa.PrivateKey, error) {
	n := curve.Params().N
	size := (bits + 7) / 8
	for {
		buf := make([]byte, size)
		readFull(s, buf)
		if bits%8 != 0 {
			buf[0] &= byte(0xff >> (8 - bits%8))
		}
		d := new(big.Int).SetBytes(buf)
		if d.Sign() == 0 || d.Cmp(n) >= 0 {
			continue
		}
		return ecdsa.ParseRawPrivateKey(curve, buf)
	}
}

func deriveRSA(s *randv2.ChaCha8, bits int) (*rsa.PrivateKey, error) {
	p, err := derivePrime(s, bits)
	if err != nil {
		return nil, err
	}
	var q *big.Int
	for {
		q, err = derivePrime(s, bits)
		if err != nil {
			return nil, err
		}
		if q.Cmp(p) != 0 {
			break
		}
	}
	if p.Cmp(q) < 0 {
		p, q = q, p
	}
	e := big.NewInt(65537)
	lambda := new(big.Int).Sub(p, big.NewInt(1))
	lq := new(big.Int).Sub(q, big.NewInt(1))
	lambda.Mul(lambda, lq)
	lambda.Div(lambda, new(big.Int).GCD(nil, nil, new(big.Int).Sub(p, big.NewInt(1)), lq))
	d := new(big.Int).ModInverse(e, lambda)
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	if err := priv.Validate(); err != nil {
		return nil, err
	}
	priv.Precompute()
	return priv, nil
}

func derivePrime(s *randv2.ChaCha8, bits int) (*big.Int, error) {
	size := bits / 16
	e := big.NewInt(65537)
	one := big.NewInt(1)
	for {
		buf := make([]byte, size)
		readFull(s, buf)
		buf[0] |= 0xc0
		buf[size-1] |= 0x01
		c := new(big.Int).SetBytes(buf)
		if c.ProbablyPrime(20) {
			mod := new(big.Int).Mod(c, e)
			if mod.Cmp(one) != 0 {
				return c, nil
			}
		}
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func errUnknownKind(kind string) error { return errString("tpmsim: unknown key kind " + kind) }
