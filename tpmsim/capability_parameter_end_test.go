package tpmsim

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func capabilityParameterEndParams(cap tpm2.TPMCap, property, count uint32) []byte {
	out := make([]byte, 0, 12)
	out = binary.BigEndian.AppendUint32(out, uint32(cap))
	out = binary.BigEndian.AppendUint32(out, property)
	out = binary.BigEndian.AppendUint32(out, count)
	return out
}

func capabilityParameterEndCommand(tag tpm2.TPMST, cc tpm2.TPMCC, body []byte, sizeDelta int) []byte {
	out := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(tag))
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)+sizeDelta))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], body)
	return out
}

func capabilityParameterEndSend(t *testing.T, s *TPM, cmd []byte) (uint32, []byte) {
	t.Helper()
	resp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(resp) < 10 {
		t.Fatalf("response has %d bytes: %x", len(resp), resp)
	}
	if size := binary.BigEndian.Uint32(resp[2:6]); int(size) != len(resp) {
		t.Fatalf("response size %d, have %d bytes: %x", size, len(resp), resp)
	}
	return binary.BigEndian.Uint32(resp[6:10]), append([]byte(nil), resp[10:]...)
}

func TestCapabilityParameterEnd(t *testing.T) {
	const (
		wantSize      = uint32(0x095) // TPM_RC_SIZE
		wantCommandSz = uint32(0x142) // TPM_RC_COMMAND_SIZE
		wantAuthSize  = uint32(0x144) // TPM_RC_AUTHSIZE
	)
	for _, tc := range []struct {
		name     string
		profile  Profile
		platform bool
	}{
		{"enrollment", DefaultProfile(), false},
		{"platform", DefaultProfile().WithPlatformCommands(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewBuilder().Profile(tc.profile).With(WithSeed([]byte("capability-parameter-end"))).Open()
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })

			params := capabilityParameterEndParams(tpm2.TPMCapTPMProperties, 0x100, 1)
			normalCmd := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, params, 0)
			normalRC, normalBody := capabilityParameterEndSend(t, s, normalCmd)
			if normalRC != 0 {
				t.Fatalf("normal GetCapability: rc=0x%x body=%x", normalRC, normalBody)
			}
			if len(normalBody) != 1+4+4+8 ||
				binary.BigEndian.Uint32(normalBody[1:5]) != uint32(tpm2.TPMCapTPMProperties) ||
				binary.BigEndian.Uint32(normalBody[5:9]) != 1 {
				t.Fatalf("normal GetCapability: malformed response %x", normalBody)
			}

			// One extra parameter byte is refused by endParameters with
			// TPM_RC_SIZE when the frame length matches the header.
			extraParams := append(append([]byte(nil), params...), 0)
			extraCmd := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, extraParams, 0)
			rc, body := capabilityParameterEndSend(t, s, extraCmd)
			if rc != wantSize || len(body) != 0 {
				t.Fatalf("GetCapability trailing parameter: rc=0x%x body=%x, want TPM_RC_SIZE (0x095)", rc, body)
			}

			// A truncated parameter area keeps the reader's first error even
			// when the failed read leaves bytes unread.
			for n := 0; n < len(params); n++ {
				cmd := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, params[:n], 0)
				rc, body := capabilityParameterEndSend(t, s, cmd)
				if rc != wantCommandSz || len(body) != 0 {
					t.Fatalf("GetCapability truncated to %d bytes: rc=0x%x body=%x, want TPM_RC_COMMAND_SIZE (0x142)", n, rc, body)
				}
			}

			// A frame header length that disagrees with the frame stays on
			// the dispatcher's command-size path.
			for _, cmd := range [][]byte{
				capabilityParameterEndCommand(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, extraParams, -1),
				capabilityParameterEndCommand(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, params, 1),
			} {
				rc, body := capabilityParameterEndSend(t, s, cmd)
				if rc != wantCommandSz || len(body) != 0 {
					t.Fatalf("GetCapability mismatched frame length: rc=0x%x body=%x, want TPM_RC_COMMAND_SIZE (0x142)", rc, body)
				}
			}

			// The documented empty-session-area difference remains local:
			// an all-zero authorization size is AUTHSIZE here.
			emptySessionBody := append(make([]byte, 4), params...)
			emptySessionCmd := capabilityParameterEndCommand(tpm2.TPMSTSessions, tpm2.TPMCCGetCapability, emptySessionBody, 0)
			rc, body = capabilityParameterEndSend(t, s, emptySessionCmd)
			if rc != wantAuthSize || len(body) != 0 {
				t.Fatalf("GetCapability empty session area: rc=0x%x body=%x, want TPM_RC_AUTHSIZE (0x144)", rc, body)
			}

			// A refused trailing parameter leaves the read-only response
			// unchanged for the next normal request.
			rc, again := capabilityParameterEndSend(t, s, normalCmd)
			if rc != 0 || !bytes.Equal(again, normalBody) {
				t.Fatalf("GetCapability after refusals: rc=0x%x body=%x, want rc=0 body=%x", rc, again, normalBody)
			}

			if !tc.platform {
				return
			}
			// Existing zero-parameter platform commands use the same SIZE
			// refusal for a trailing parameter byte.
			for _, control := range []struct {
				name    string
				cc      tpm2.TPMCC
				bodyLen int
			}{
				{"ReadClock", tpm2.TPMCCReadClock, 25},
				{"GetTestResult", tpm2.TPMCCGetTestResult, 6},
			} {
				t.Run(control.name, func(t *testing.T) {
					normal := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, control.cc, nil, 0)
					rc, body := capabilityParameterEndSend(t, s, normal)
					if rc != 0 || len(body) != control.bodyLen {
						t.Fatalf("%s: rc=0x%x body=%x, want success with %d bytes", control.name, rc, body, control.bodyLen)
					}
					extra := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, control.cc, []byte{0}, 0)
					rc, body = capabilityParameterEndSend(t, s, extra)
					if rc != wantSize || len(body) != 0 {
						t.Fatalf("%s trailing parameter: rc=0x%x body=%x, want TPM_RC_SIZE (0x095)", control.name, rc, body)
					}
					mismatch := capabilityParameterEndCommand(tpm2.TPMSTNoSessions, control.cc, []byte{0}, -1)
					rc, body = capabilityParameterEndSend(t, s, mismatch)
					if rc != wantCommandSz || len(body) != 0 {
						t.Fatalf("%s mismatched frame length: rc=0x%x body=%x, want TPM_RC_COMMAND_SIZE (0x142)", control.name, rc, body)
					}
					rc, _ = capabilityParameterEndSend(t, s, normal)
					if rc != 0 {
						t.Fatalf("%s after refusals: rc=0x%x", control.name, rc)
					}
				})
			}
		})
	}
}
