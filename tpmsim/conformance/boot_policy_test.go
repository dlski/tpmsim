package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func policySel(hash tpm2.TPMAlgID, mask ...byte) tpm2.TPMLPCRSelection {
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: hash, PCRSelect: mask}}}
}

func policyPCRParams(digest []byte, sel tpm2.TPMLPCRSelection) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(digest)))
	p = append(p, digest...)
	return append(p, tpm2.Marshal(sel)...)
}

func rawPolicyRC(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, ps tpm2.TPMHandle, params []byte) uint32 {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(10+4+len(params)))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(ps))
	out, err := tr.Send(append(cmd, params...))
	if err != nil || len(out) < 10 {
		t.Fatalf("Send(0x%x): %v, %d bytes", uint32(cc), err, len(out))
	}
	return binary.BigEndian.Uint32(out[6:10])
}

func wantRawRC(t *testing.T, what string, got, want uint32) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: rc=0x%03x, want 0x%03x", what, got, want)
	}
}

func TestPolicyPCRRealValidationRestart(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("boot-policy-pcr")))
	tr := s.Transport()
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	zero := make([]byte, 32)
	sel := policySel(tpm2.TPMAlgSHA256, 1, 0, 0)
	value2 := uint32(tpm2.TPMRCValue) | 0x40 | (2 << 8)
	value1 := uint32(tpm2.TPMRCValue) | 0x40 | (1 << 8)
	size1 := uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8)
	for _, tc := range []struct {
		name           string
		sel            tpm2.TPMLPCRSelection
		digest, params []byte
		want           uint32
	}{
		{"short mask", policySel(tpm2.TPMAlgSHA256, 1), nil, nil, value2},
		{"four-byte mask", policySel(tpm2.TPMAlgSHA256, 1, 0, 0, 0), nil, nil, value2},
		{"unallocated bank", policySel(tpm2.TPMAlgNull, 1, 0, 0), nil, nil, value2},
		{"short digest", sel, []byte{1, 2}, nil, size1},
		{"trailing byte", sel, nil, append(policyPCRParams(nil, sel), 0), uint32(tpm2.TPMRCSize)},
	} {
		params := tc.params
		if params == nil {
			params = policyPCRParams(tc.digest, tc.sel)
		}
		wantRawRC(t, tc.name, rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ps, params), tc.want)
		if d := policyDigest(t, tr, ps); !bytes.Equal(d, zero) {
			t.Fatalf("%s changed digest to %x", tc.name, d)
		}
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ps, policyPCRParams(nil, sel)); got != 0 {
		t.Fatalf("PolicyPCR: rc=0x%03x", got)
	}
	composite := sha256.Sum256(make([]byte, 32))
	exp := append([]byte(nil), zero...)
	exp = binary.BigEndian.AppendUint32(exp, uint32(tpm2.TPMCCPolicyPCR))
	exp = append(append(exp, tpm2.Marshal(sel)...), composite[:]...)
	wantDigest := sha256.Sum256(exp)
	after := policyDigest(t, tr, ps)
	if !bytes.Equal(after, wantDigest[:]) {
		t.Fatalf("PolicyPCR digest = %x, want %x", after, wantDigest[:])
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ps, policyPCRParams(bytes.Repeat([]byte{0xaa}, 32), sel)); got != value1 {
		t.Fatalf("digest mismatch rc=0x%03x, want 0x%03x", got, value1)
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, after) {
		t.Fatalf("digest mismatch changed digest to %x", d)
	}
	if _, err := (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(0), Digests: tpm2.TPMLDigestValues{
		Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{1}, 32)}},
	}}).Execute(tr); err != nil {
		t.Fatalf("PCRExtend: %v", err)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ps, policyPCRParams(nil, sel)); got != uint32(tpm2.TPMRCPCRChanged) {
		t.Fatalf("PCR changed rc=0x%03x, want 0x%03x", got, uint32(tpm2.TPMRCPCRChanged))
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, after) {
		t.Fatalf("PCR changed refusal changed digest to %x", d)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); got != 0 {
		t.Fatalf("PolicyRestart: rc=0x%03x", got)
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, zero) {
		t.Fatalf("PolicyRestart digest = %x, want zero", d)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ps, policyPCRParams(nil, sel)); got != 0 {
		t.Fatalf("PolicyPCR after restart: rc=0x%03x", got)
	}
}

func TestPolicyCommandCodeAndTrialCalculator(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("boot-policy-cc-trial")))
	tr := s.Transport()
	zero := make([]byte, 32)
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	codeParam := func(cc tpm2.TPMCC) []byte { return binary.BigEndian.AppendUint32(nil, uint32(cc)) }
	value1 := uint32(tpm2.TPMRCValue) | 0x40 | (1 << 8)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, codeParam(tpm2.TPMCCRewrap)); got != tpParam1(tpm2.TPMRCPolicyCC) {
		t.Fatalf("unimplemented command rc=0x%03x, want 0x%03x", got, tpParam1(tpm2.TPMRCPolicyCC))
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, zero) {
		t.Fatalf("unimplemented command changed digest to %x", d)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, codeParam(tpm2.TPMCCPCRRead)); got != 0 {
		t.Fatalf("PolicyCommandCode: rc=0x%03x", got)
	}
	after := policyDigest(t, tr, ps)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, codeParam(tpm2.TPMCCGetRandom)); got != value1 {
		t.Fatalf("conflicting command rc=0x%03x, want 0x%03x", got, value1)
	}
	if d := policyDigest(t, tr, ps); !bytes.Equal(d, after) {
		t.Fatalf("conflict changed digest to %x", d)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); got != 0 {
		t.Fatalf("PolicyRestart: rc=0x%03x", got)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, codeParam(tpm2.TPMCCGetRandom)); got != 0 {
		t.Fatalf("command after restart: rc=0x%03x", got)
	}
	ss := startPolicySession(t, tr, tpm2.TPMSETrial)
	sel := policySel(tpm2.TPMAlgSHA256, 1, 0, 0)
	supplied := bytes.Repeat([]byte{0x5a}, 32)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ss, policyPCRParams(supplied, sel)); got != 0 {
		t.Fatalf("trial PolicyPCR: rc=0x%03x", got)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ss, codeParam(tpm2.TPMCCPCRRead)); got != 0 {
		t.Fatalf("trial PolicyCommandCode: rc=0x%03x", got)
	}
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyPCR{Pcrs: sel, PcrDigest: tpm2.TPM2BDigest{Buffer: supplied}}).Update(calc); err != nil {
		t.Fatalf("calculator PolicyPCR: %v", err)
	}
	if err := (tpm2.PolicyCommandCode{Code: tpm2.TPMCCPCRRead}).Update(calc); err != nil {
		t.Fatalf("calculator PolicyCommandCode: %v", err)
	}
	if got, want := policyDigest(t, tr, ss), calc.Hash().Digest; !bytes.Equal(got, want) {
		t.Fatalf("trial digest = %x, want calculator %x", got, want)
	}
	if _, err := (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(0), Digests: tpm2.TPMLDigestValues{
		Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{2}, 32)}},
	}}).Execute(tr); err != nil {
		t.Fatalf("PCRExtend: %v", err)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPCR, ss, policyPCRParams(supplied, sel)); got != 0 {
		t.Fatalf("trial PolicyPCR after PCR change: rc=0x%03x", got)
	}
}
