package image

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"testing"
)

func TestEnvelopeCompatibility(t *testing.T) {
	type state struct {
		Version int
		Clock   uint64
	}
	original := state{Version: 4, Clock: 127}
	var raw bytes.Buffer
	if err := gob.NewEncoder(&raw).Encode(&original); err != nil {
		t.Fatal(err)
	}
	// Reproduce the original wire format independently of the current header constants.
	old := append([]byte("TPMSIMv1"), binary.BigEndian.AppendUint32(nil, uint32(raw.Len()))...)
	sum := sha256.Sum256(raw.Bytes())
	old = append(old, sum[:]...)
	old = append(old, raw.Bytes()...)
	data, err := Encode(&original)
	if err != nil || !bytes.Equal(old, data) {
		t.Fatalf("legacy encoding changed: %v", err)
	}
	var restored state
	if err := Decode(old, &restored); err != nil || restored != original {
		t.Fatalf("restore: %v, %v", restored, err)
	}
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		if Decode(bad, &restored) == nil {
			t.Fatalf("accepted corruption at %d", i)
		}
		if Decode(data[:i], &restored) == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
}
