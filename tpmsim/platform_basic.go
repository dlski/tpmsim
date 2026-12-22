package tpmsim

import (
	"bytes"
	"io"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// platformExactParams rejects a command whose parameter area is not exactly
// want bytes long, whether it is truncated or has trailing bytes.
func platformExactParams(c *cmdCtx, want int) error {
	if len(c.params) < want {
		return wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	if len(c.params) > want {
		return wire.Errorf(tpm2.TPMRCSize, "tpmsim: trailing parameters")
	}
	return nil
}

// cmdGetRandom implements TPM2_GetRandom (Part 3 §16.1).
// Cap the draw at 64 bytes and return no partial result if the provider fails.
func cmdGetRandom(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 2); err != nil {
		return nil, nil, err
	}
	n := int(c.p.U16())
	n = min(n, maxDigestSize)
	out := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(s.cfg.rand, out); err != nil {
			return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: reading randomness: %v", err)
		}
	}
	var w wire.Writer
	w.TPM2B(out)
	return nil, w.Bytes(), nil
}

// cmdReadClock implements TPM2_ReadClock (Part 3 §29.1).
// Report elapsed Time alongside Clock, reset counters and the safe flag.
func cmdReadClock(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.U64(s.life.elapsedMS)
	s.writeClockInfo(&w)
	return nil, w.Bytes(), nil
}

// platformSHA256SelfTest runs a deterministic known-answer check through the
// package's hash adapter. It is a functional integrity check, not a
// certification or validation claim.
func platformSHA256SelfTest() error {
	const message = "abc"
	want := []byte{
		0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
		0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
		0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
		0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
	}
	h, ok := tpmalg.LookupHash(tpm2.TPMAlgSHA256)
	if !ok {
		return wire.Errorf(tpm2.TPMRCFailure, "tpmsim: SHA-256 self-check: hash implementation unavailable")
	}
	if !bytes.Equal(h.Digest([]byte(message)), want) {
		return wire.Errorf(tpm2.TPMRCFailure, "tpmsim: SHA-256 self-check: known-answer mismatch")
	}
	return nil
}

// cmdSelfTest implements TPM2_SelfTest (Part 3 §10.2).
// Run the synchronous SHA-256 known-answer check after validating fullTest.
func cmdSelfTest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 1); err != nil {
		return nil, nil, err
	}
	fullTest := c.p.U8()
	if fullTest != 0 && fullTest != 1 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	return nil, nil, s.runDiagnostics()
}

// cmdGetTestResult implements TPM2_GetTestResult (Part 3 §10.4).
// Return the diagnostic result with an empty vendor buffer.
func cmdGetTestResult(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.TPM2B(nil)
	w.U32(uint32(s.life.testResult))
	return nil, w.Bytes(), nil
}

// runDiagnostics models a device with a single synchronous known-answer
// test. A power cycle clears the recorded result.
func (s *TPM) runDiagnostics() error {
	err := platformSHA256SelfTest()
	s.life.testResult = 0
	if err != nil {
		s.life.testResult = rcOf(err)
	}
	return err
}

// cmdIncrementalSelfTest implements TPM2_IncrementalSelfTest (Part 3 §10.3).
// Validate the requested algorithms and report any remaining self-test work.
func cmdIncrementalSelfTest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	n := c.p.U32()
	if c.p.Err() != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	if n > 64 {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if err := platformExactParams(c, 4+int(n)*2); err != nil {
		return nil, nil, err
	}
	for range n {
		id := tpm2.TPMAlgID(c.p.U16())
		if !s.implementsAlgorithm(id) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
	}
	if n != 0 {
		if err := s.runDiagnostics(); err != nil {
			return nil, nil, err
		}
	}
	var w wire.Writer
	w.U32(0)
	return nil, w.Bytes(), nil
}
