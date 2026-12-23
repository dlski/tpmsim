// Package image encodes the envelope around trusted simulator state.
// The checksum detects damage. It provides no authenticity or rollback protection.
package image

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
)

const magic = "TPMSIMv1"
const headerSize = len(magic) + 4 + sha256.Size

// Encode wraps a gob-encodable value. Include any schema version in the value
// itself.
func Encode(state any) ([]byte, error) {
	var payload bytes.Buffer
	if err := gob.NewEncoder(&payload).Encode(state); err != nil {
		return nil, fmt.Errorf("tpmsim: encoding state: %w", err)
	}
	sum := sha256.Sum256(payload.Bytes())
	out := make([]byte, 0, headerSize+payload.Len())
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint32(out, uint32(payload.Len()))
	out = append(out, sum[:]...)
	return append(out, payload.Bytes()...), nil
}

// Decode checks the envelope before decoding into dst. Supply a pointer to a
// fresh value so omitted fields cannot retain old state.
func Decode(data []byte, dst any) error {
	if len(data) == 0 {
		return errors.New("empty image")
	}
	if len(data) < headerSize || string(data[:len(magic)]) != magic {
		return errors.New("bad magic")
	}
	size := binary.BigEndian.Uint32(data[len(magic):])
	payload := data[headerSize:]
	if len(payload) != int(size) {
		return errors.New("length mismatch")
	}
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], data[headerSize-sha256.Size:headerSize]) {
		return errors.New("integrity check failed")
	}
	return gob.NewDecoder(bytes.NewReader(payload)).Decode(dst)
}
