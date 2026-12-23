package refsim

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func capabilityParameterEndParams(cap tpm2.TPMCap, property, count uint32) []byte {
	out := make([]byte, 0, 12)
	out = binary.BigEndian.AppendUint32(out, uint32(cap))
	out = binary.BigEndian.AppendUint32(out, property)
	out = binary.BigEndian.AppendUint32(out, count)
	return out
}

func commandFrame(tag tpm2.TPMST, cc tpm2.TPMCC, body []byte) []byte {
	out := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(tag))
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], body)
	return out
}

func sendFrame(t *testing.T, tr transport.TPM, cmd []byte) (uint32, []byte) {
	t.Helper()
	resp, err := tr.Send(cmd)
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
	params := capabilityParameterEndParams(tpm2.TPMCapTPMProperties, 0x100, 1)
	normal := commandFrame(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, params)
	extraParams := append(append([]byte(nil), params...), 0)
	extra := commandFrame(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, extraParams)
	emptySessionBody := append(make([]byte, 4), params...)
	emptySession := commandFrame(tpm2.TPMSTSessions, tpm2.TPMCCGetCapability, emptySessionBody)

	checkGetCapability := func(t *testing.T, tr transport.TPM, engine string) {
		t.Helper()
		rc, normalBody := sendFrame(t, tr, normal)
		if rc != 0 {
			t.Fatalf("normal GetCapability: rc=0x%x body=%x", rc, normalBody)
		}
		if len(normalBody) < 9 ||
			binary.BigEndian.Uint32(normalBody[1:5]) != uint32(tpm2.TPMCapTPMProperties) ||
			binary.BigEndian.Uint32(normalBody[5:9]) != 1 {
			t.Fatalf("normal GetCapability: malformed response %x", normalBody)
		}
		rc, body := sendFrame(t, tr, extra)
		if rc != wantSize || len(body) != 0 {
			t.Fatalf("GetCapability trailing parameter: rc=0x%x body=%x, want TPM_RC_SIZE (0x095)", rc, body)
		}
		rc, after := sendFrame(t, tr, normal)
		if rc != 0 || !bytes.Equal(after, normalBody) {
			t.Fatalf("GetCapability after refusal: rc=0x%x body=%x, want rc=0 body=%x", rc, after, normalBody)
		}
		rc, body = sendFrame(t, tr, emptySession)
		wantEmpty := wantSize
		if engine == "platform" || engine == "enrollment" {
			wantEmpty = wantAuthSize
		}
		if rc != wantEmpty || len(body) != 0 {
			t.Fatalf("empty-session GetCapability: rc=0x%x body=%x, want 0x%x", rc, body, wantEmpty)
		}
		for _, n := range []int{0, 2, 4, 8, 11} {
			truncated := commandFrame(tpm2.TPMSTNoSessions, tpm2.TPMCCGetCapability, params[:n])
			rc, body := sendFrame(t, tr, truncated)
			want := wantCommandSz
			if engine == "Microsoft" || engine == "swtpm" {
				// Expect INSUFFICIENT at the first incomplete
				// 32-bit field on both comparison engines.
				want = uint32(tpm2.TPMRCInsufficient) | 0x40 | uint32((n/4+1)<<8)
			}
			if rc != want || len(body) != 0 {
				t.Fatalf("truncated-%d GetCapability: rc=0x%x body=%x, want 0x%x", n, rc, body, want)
			}
		}
	}

	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			checkGetCapability(t, tr, engine)
			for _, control := range []struct {
				name string
				cc   tpm2.TPMCC
			}{
				{"ReadClock", tpm2.TPMCCReadClock},
				{"GetTestResult", tpm2.TPMCCGetTestResult},
			} {
				t.Run(control.name, func(t *testing.T) {
					normal := commandFrame(tpm2.TPMSTNoSessions, control.cc, nil)
					rc, body := sendFrame(t, tr, normal)
					if rc != 0 || len(body) == 0 {
						t.Fatalf("%s: rc=0x%x body=%x, want success with parameters", control.name, rc, body)
					}
					extra := commandFrame(tpm2.TPMSTNoSessions, control.cc, []byte{0})
					rc, body = sendFrame(t, tr, extra)
					if rc != wantSize || len(body) != 0 {
						t.Fatalf("%s trailing parameter: rc=0x%x body=%x, want TPM_RC_SIZE (0x095)", control.name, rc, body)
					}
					rc, _ = sendFrame(t, tr, normal)
					if rc != 0 {
						t.Fatalf("%s after refusal: rc=0x%x", control.name, rc)
					}
				})
			}
		})
	}

	// The enrollment profile defines GetCapability but not the platform
	// controls, so its control covers GetCapability alone.
	t.Run("enrollment", func(t *testing.T) {
		dev, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile()).
			With(tpmsim.WithSeed([]byte("capability-parameter-end-enrollment"))).Open()
		if err != nil {
			t.Fatalf("open enrollment: %v", err)
		}
		t.Cleanup(func() { _ = dev.Close() })
		checkGetCapability(t, dev.Transport(), "enrollment")
	})
}
