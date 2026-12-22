package alg

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// CryptFirstParameter encrypts (for a response) or decrypts (for a request)
// the payload of the first TPM2B parameter in params. The two-byte size prefix
// and any parameters after the first TPM2B are preserved unchanged. It returns
// a fresh copy and never modifies any input slice.
func CryptFirstParameter(hash tpm2.TPMAlgID, bits uint16, sessionValue, newer, older, params []byte, encrypt bool) ([]byte, error) {
	h, ok := CryptoHash(hash)
	if !ok {
		return nil, fmt.Errorf("tpmsim: unsupported CFB hash algorithm %#x", uint16(hash))
	}
	switch bits {
	case 128, 192, 256:
	default:
		return nil, fmt.Errorf("tpmsim: unsupported AES key size %d bits", bits)
	}
	if len(params) < 2 {
		return nil, fmt.Errorf("tpmsim: truncated TPM2B size prefix")
	}
	size := int(binary.BigEndian.Uint16(params[:2]))
	if size > len(params)-2 {
		return nil, fmt.Errorf("tpmsim: TPM2B payload size %d exceeds %d available bytes", size, len(params)-2)
	}

	keySizeBytes := int(bits) / 8
	keyIV := tpm2.KDFa(h, sessionValue, "CFB", newer, older, (keySizeBytes+aes.BlockSize)*8)
	if len(keyIV) != keySizeBytes+aes.BlockSize {
		return nil, fmt.Errorf("tpmsim: CFB key derivation returned %d bytes, want %d", len(keyIV), keySizeBytes+aes.BlockSize)
	}
	block, err := aes.NewCipher(keyIV[:keySizeBytes])
	if err != nil {
		return nil, fmt.Errorf("tpmsim: AES CFB setup: %w", err)
	}

	var stream cipher.Stream
	if encrypt {
		//lint:ignore SA1019 TPM 2.0 parameter encryption specifies AES CFB
		// with the KDFa-derived key and IV.
		stream = cipher.NewCFBEncrypter(block, keyIV[keySizeBytes:])
	} else {
		//lint:ignore SA1019 TPM 2.0 parameter decryption specifies AES CFB
		// with the KDFa-derived key and IV.
		stream = cipher.NewCFBDecrypter(block, keyIV[keySizeBytes:])
	}

	out := make([]byte, len(params))
	copy(out, params)
	payload := out[2 : 2+size]
	stream.XORKeyStream(payload, params[2:2+size])
	return out, nil
}
