package refsim

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	platformParam1Value  = uint32(tpm2.TPMRCValue) | 0x40 | (1 << 8)
	platformParam1Size   = uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8)
	platformParam1Type   = uint32(tpm2.TPMRCType) | 0x40 | (1 << 8)
	platformHandle1Value = uint32(tpm2.TPMRCValue) | (1 << 8)
)

func platformControlsReadClock(t *testing.T, tr transport.TPM) tpm2.TPMSTimeInfo {
	t.Helper()
	rsp, err := (tpm2.ReadClock{}).Execute(tr)
	if err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	return rsp.CurrentTime
}

func TestPlatformControlsSelfTest(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			for _, full := range []byte{0, 1} {
				rc, body := sendCommand(t, tr, tpm2.TPMCCSelfTest, nil, nil, []byte{full})
				if rc != 0 || len(body) != 0 {
					t.Fatalf("SelfTest(%d): rc=%#x body=%x, want success with no parameters", full, rc, body)
				}
			}
			rc, body := sendCommand(t, tr, tpm2.TPMCCGetTestResult, nil, nil, nil)
			if rc != 0 || len(body) != 6 {
				t.Fatalf("GetTestResult: rc=%#x body=%x, want 6-byte body", rc, body)
			}
			if size := binary.BigEndian.Uint16(body[:2]); size != 0 {
				t.Fatalf("GetTestResult outData size %d, want 0", size)
			}
			if result := binary.BigEndian.Uint32(body[2:]); result != 0 {
				t.Fatalf("GetTestResult result %#x, want TPM_RC_SUCCESS", result)
			}
			rc, body = sendCommand(t, tr, tpm2.TPMCCSelfTest, nil, nil, []byte{2})
			if rc != platformParam1Value || len(body) != 0 {
				t.Fatalf("SelfTest(2): rc=%#x body=%x, want TPM_RC_VALUE parameter 1 (%#x)", rc, body, platformParam1Value)
			}
			// A refused self-test leaves the last successful result intact.
			if rc, body := sendCommand(t, tr, tpm2.TPMCCGetTestResult, nil, nil, nil); rc != 0 || len(body) != 6 ||
				binary.BigEndian.Uint32(body[2:]) != 0 {
				t.Fatalf("GetTestResult after refusal: rc=%#x body=%x", rc, body)
			}
		})
	}
}

func TestPlatformControlsIncrementalSelfTest(t *testing.T) {
	sha256List := []byte{0, 0, 0, 1, 0, 11}
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			// These reference builds defer some tests. The simulator completes
			// its simulated self-tests synchronously.
			rc, body := sendCommand(t, tr, tpm2.TPMCCIncrementalSelfTest, nil, nil, sha256List)
			if rc != 0 || len(body) < 4 {
				t.Fatalf("incremental SHA-256: rc=%#x body=%x", rc, body)
			}
			count := binary.BigEndian.Uint32(body)
			if uint64(len(body)) != 4+2*uint64(count) || (count == 0) != (engine == "platform") {
				t.Fatalf("unexpected pending algorithm list: count=%d body=%x", count, body)
			}
			t.Logf("pending algorithms after SHA-256: %d", count)
			for i := 4; i < len(body); i += 2 {
				if tpm2.TPMAlgID(binary.BigEndian.Uint16(body[i:])) == tpm2.TPMAlgSHA256 {
					t.Fatal("tested SHA-256 remains pending")
				}
			}
			// An empty request still returns a well-formed list.
			rc, body = sendCommand(t, tr, tpm2.TPMCCIncrementalSelfTest, nil, nil, make([]byte, 4))
			if rc != 0 || len(body) < 4 {
				t.Fatalf("empty list: rc=%#x body=%x, want a successful todo list", rc, body)
			}
			if count := binary.BigEndian.Uint32(body[:4]); len(body) != 4+int(count)*2 {
				t.Fatalf("empty list: malformed todo list body=%x", body)
			}
			rc, body = sendCommand(t, tr, tpm2.TPMCCIncrementalSelfTest, nil, nil,
				[]byte{0, 0, 0, 1, 0xff, 0xff})
			if rc != platformParam1Value || len(body) != 0 {
				t.Fatalf("unsupported algorithm: rc=%#x body=%x, want TPM_RC_VALUE parameter 1 (%#x)", rc, body, platformParam1Value)
			}
			// A full self-test leaves no pending work on the next incremental call.
			if rc, body := sendCommand(t, tr, tpm2.TPMCCSelfTest, nil, nil, []byte{1}); rc != 0 || len(body) != 0 {
				t.Fatalf("SelfTest(1): rc=%#x body=%x", rc, body)
			}
			rc, body = sendCommand(t, tr, tpm2.TPMCCIncrementalSelfTest, nil, nil, sha256List)
			if rc != 0 || !bytes.Equal(body, make([]byte, 4)) {
				t.Fatalf("after SelfTest(1): rc=%#x body=%x, want an empty todo list", rc, body)
			}
		})
	}
}

func TestPlatformControlsStirRandom(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			for _, n := range []int{0, 1, 32, 128} {
				data := bytes.Repeat([]byte{byte(0xa0 + n)}, n)
				params := tpm2.Marshal(tpm2.TPM2BSensitiveData{Buffer: data})
				rc, body := sendCommand(t, tr, tpm2.TPMCCStirRandom, nil, nil, params)
				if rc != 0 || len(body) != 0 {
					t.Fatalf("StirRandom(%d bytes): rc=%#x body=%x, want success with no parameters", n, rc, body)
				}
			}
			random, err := (tpm2.GetRandom{BytesRequested: 16}).Execute(tr)
			if err != nil {
				t.Fatalf("GetRandom after StirRandom: %v", err)
			}
			if len(random.RandomBytes.Buffer) != 16 {
				t.Fatalf("GetRandom returned %d bytes, want 16", len(random.RandomBytes.Buffer))
			}
			oversized := make([]byte, 2+129)
			binary.BigEndian.PutUint16(oversized, 129)
			rc, body := sendCommand(t, tr, tpm2.TPMCCStirRandom, nil, nil, oversized)
			if rc != platformParam1Size || len(body) != 0 {
				t.Fatalf("oversized StirRandom: rc=%#x body=%x, want TPM_RC_SIZE parameter 1 (%#x)", rc, body, platformParam1Size)
			}
		})
	}
}

func TestPlatformControlsClockSet(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			base := platformControlsReadClock(t, tr).ClockInfo.Clock
			target := base + 1_000_000
			set := func(handle tpm2.TPMHandle, value uint64) (uint32, []byte) {
				return sendPasswordCommand(t, tr, tpm2.TPMCCClockSet, handle, binary.BigEndian.AppendUint64(nil, value))
			}
			if rc, _ := set(tpm2.TPMRHPlatform, target); rc != 0 {
				t.Fatalf("ClockSet(platform, %d): rc=%#x, want success", target, rc)
			}
			after := platformControlsReadClock(t, tr).ClockInfo.Clock
			if after < target {
				t.Fatalf("Clock after set = %d, want at least %d", after, target)
			}
			// The current clock is the lower bound: an earlier value is refused.
			for _, value := range []uint64{0, target - 1} {
				rc, body := set(tpm2.TPMRHPlatform, value)
				if rc != platformParam1Value || len(body) != 0 {
					t.Fatalf("ClockSet(platform, %d): rc=%#x body=%x, want TPM_RC_VALUE parameter 1 (%#x)",
						value, rc, body, platformParam1Value)
				}
			}
			if now := platformControlsReadClock(t, tr).ClockInfo.Clock; now < after {
				t.Fatalf("Clock went backwards after refused sets: %d, was %d", now, after)
			}
			if rc, _ := set(tpm2.TPMRHOwner, target+1_000_000); rc != 0 {
				t.Fatalf("ClockSet(owner): rc=%#x, want success", rc)
			}
			if rc, body := set(tpm2.TPMRHEndorsement, target+2_000_000); rc != platformHandle1Value || len(body) != 0 {
				t.Fatalf("ClockSet(endorsement): rc=%#x body=%x, want TPM_RC_VALUE handle 1 (%#x)",
					rc, body, platformHandle1Value)
			}
		})
	}
}

func TestPlatformControlsClockRateAdjust(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			before := platformControlsReadClock(t, tr).ClockInfo.Clock
			for _, adjust := range []int8{-3, -2, -1, 0, 1, 2, 3} {
				rc, _ := sendPasswordCommand(t, tr, tpm2.TPMCCClockRateAdjust,
					tpm2.TPMRHPlatform, []byte{byte(adjust)})
				if rc != 0 {
					t.Fatalf("ClockRateAdjust(%d): rc=%#x, want success", adjust, rc)
				}
			}
			if after := platformControlsReadClock(t, tr).ClockInfo.Clock; after < before {
				t.Fatalf("Clock went backwards after rate adjustments: %d, was %d", after, before)
			}
			rc, body := sendPasswordCommand(t, tr, tpm2.TPMCCClockRateAdjust,
				tpm2.TPMRHOwner, []byte{byte(4)})
			if rc != platformParam1Value || len(body) != 0 {
				t.Fatalf("ClockRateAdjust(4): rc=%#x body=%x, want TPM_RC_VALUE parameter 1 (%#x)",
					rc, body, platformParam1Value)
			}
			rc, body = sendPasswordCommand(t, tr, tpm2.TPMCCClockRateAdjust,
				tpm2.TPMRHEndorsement, []byte{0})
			if rc != platformHandle1Value || len(body) != 0 {
				t.Fatalf("ClockRateAdjust(endorsement): rc=%#x body=%x, want TPM_RC_VALUE handle 1 (%#x)",
					rc, body, platformHandle1Value)
			}
		})
	}
}

func TestPlatformControlsTestParms(t *testing.T) {
	rsa := tpm2.TPMTPublicParms{
		Type:       tpm2.TPMAlgRSA,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{KeyBits: 2048}),
	}
	ecc := tpm2.TPMTPublicParms{
		Type: tpm2.TPMAlgECC,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
		}),
	}
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			for _, p := range []tpm2.TPMTPublicParms{rsa, ecc} {
				if _, err := (tpm2.TestParms{Parameters: p}).Execute(tr); err != nil {
					t.Fatalf("TestParms(%v): %v", p.Type, err)
				}
			}
			// Pin the tested builds' parameter sets separately from the common cases.
			const keySize = uint32(tpm2.TPMRCKeySize) | 0x140
			for _, tc := range []struct {
				bits                       tpm2.TPMKeyBits
				platform, microsoft, swtpm uint32
			}{
				{1024, keySize, 0, 0},
				{1234, keySize, platformParam1Value, platformParam1Value},
				{3072, 0, platformParam1Value, 0},
				{4096, 0, platformParam1Value, platformParam1Value},
			} {
				want := map[string]uint32{"platform": tc.platform, "Microsoft": tc.microsoft, "swtpm": tc.swtpm}[engine]
				params := rsa
				params.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{KeyBits: tc.bits})
				_, err := (tpm2.TestParms{Parameters: params}).Execute(tr)
				if got := protectedPolicyLockoutRC(err); got != want {
					t.Fatalf("RSA %d: rc=%#x, want %#x", tc.bits, got, want)
				}
			}
			p224 := ecc
			p224.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP224})
			var want uint32
			if engine == "platform" {
				want = uint32(tpm2.TPMRCCurve) | 0x140
			}
			if _, err := (tpm2.TestParms{Parameters: p224}).Execute(tr); protectedPolicyLockoutRC(err) != want {
				t.Fatalf("P-224: %v, want rc=%#x", err, want)
			}

			// TPM_ALG_NULL is not a valid TPMT_PUBLIC_PARMS type selector.
			rc, body := sendCommand(t, tr, tpm2.TPMCCTestParms, nil, nil, []byte{0x00, 0x10})
			if rc != platformParam1Type || len(body) != 0 {
				t.Fatalf("TestParms(NULL type): rc=%#x body=%x, want TPM_RC_TYPE parameter 1 (%#x)",
					rc, body, platformParam1Type)
			}
			if _, err := (tpm2.TestParms{Parameters: rsa}).Execute(tr); err != nil {
				t.Fatalf("TestParms after refusal: %v", err)
			}
		})
	}
}
