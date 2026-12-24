package mlkem768

import (
	"bytes"
	"crypto/mlkem"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Encapsulate runs TPM2_Encapsulate. An optional audit or response encryption
// session needs the public key's Name. The shared secret is sensitive.
func Encapsulate(t transport.TPM, key tpm2.NamedHandle, session tpm2.Session) (secret, ciphertext []byte, err error) {
	if session != nil && session.IsDecryption() {
		return nil, nil, errors.New("mlkem768: no input parameter to encrypt")
	}
	return exchange(t, CCEncapsulate, key, session, nil)
}

// Decapsulate runs TPM2_Decapsulate with a single USER authorization session.
// A nil session uses an empty password.
func Decapsulate(t transport.TPM, key tpm2.NamedHandle, session tpm2.Session, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) > 65535 {
		return nil, errors.New("mlkem768: ciphertext exceeds TPM2B size")
	}
	if session == nil {
		session = tpm2.PasswordAuth(nil)
	}
	var w wire.Writer
	w.TPM2B(ciphertext)
	secret, _, err := exchange(t, CCDecapsulate, key, session, w.Bytes())
	return secret, err
}

var errResponse = errors.New("mlkem768: malformed TPM response")

func exchange(t transport.TPM, cc tpm2.TPMCC, key tpm2.NamedHandle, s tpm2.Session, params []byte) (secret, ciphertext []byte, err error) {
	response, err := client.Single(t, cc, key, s, params)
	if err != nil {
		return nil, nil, err
	}
	r := wire.NewReader(response)
	secret = bytes.Clone(r.TPM2B())
	if cc == CCEncapsulate {
		ciphertext = bytes.Clone(r.TPM2B())
		if len(ciphertext) != mlkem.CiphertextSize768 {
			return nil, nil, errResponse
		}
	}
	if r.Err() != nil || r.Remaining() != 0 || len(secret) != mlkem.SharedKeySize {
		return nil, nil, errResponse
	}
	return secret, ciphertext, nil
}
