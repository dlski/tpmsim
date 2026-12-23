package conformance_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// Part 3 §5.5 sets the minimum even when the command has no auth handles.
func TestShortSessionArea(t *testing.T) {
	for _, profile := range []tpmsim.Profile{tpmsim.DefaultProfile(), tpmsim.DefaultProfile().WithPlatformCommands()} {
		s := openBasicProfile(t, profile)
		tr := s.Transport()
		for n := 0; n < 9; n++ {
			frame := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
			for _, v := range []uint32{uint32(26 + n), uint32(tpm2.TPMCCGetCapability), uint32(n)} {
				frame = binary.BigEndian.AppendUint32(frame, v)
			}
			frame = append(frame, make([]byte, n)...)
			for _, v := range []uint32{uint32(tpm2.TPMCapTPMProperties), uint32(tpm2.TPMPTManufacturer), 1} {
				frame = binary.BigEndian.AppendUint32(frame, v)
			}
			resp, err := tr.Send(frame)
			if err != nil {
				t.Fatal(err)
			}
			want := []byte{0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x44} // NO_SESSIONS, 10, AUTHSIZE
			if !bytes.Equal(resp, want) {
				t.Fatalf("authorizationSize %d: %x", n, resp)
			}
		}
	}
}
