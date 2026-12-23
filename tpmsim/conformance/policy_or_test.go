package conformance_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func TestPolicyORPlatformCalculatorAndGuards(t *testing.T) {
	params := func(count uint32, ds ...[]byte) []byte {
		p := binary.BigEndian.AppendUint32(nil, count)
		for _, d := range ds {
			p = binary.BigEndian.AppendUint16(p, uint16(len(d)))
			p = append(p, d...)
		}
		return p
	}
	off := openBasicProfile(t, tpmsim.DefaultProfile(), tpmsim.WithSeed([]byte("policy-or-off")))
	offTR := off.Transport()
	offPS := startPolicySession(t, offTR, tpm2.TPMSEPolicy)
	if got := rawPolicyRC(t, offTR, tpm2.TPMCCPolicyOR, offPS, params(2, make([]byte, 32), make([]byte, 32))); got != uint32(tpm2.TPMRCCommandCode) {
		t.Fatalf("default profile rc=0x%03x, want TPM_RC_COMMAND_CODE", got)
	}

	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-or")))
	tr := s.Transport()
	d1, d2 := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	size1, value1, cmdSize := tpParam1(tpm2.TPMRCSize), tpParam1(tpm2.TPMRCValue), uint32(tpm2.TPMRCCommandSize)
	ccParam := func(cc tpm2.TPMCC) []byte { return binary.BigEndian.AppendUint32(nil, uint32(cc)) }

	trial := startPolicySession(t, tr, tpm2.TPMSETrial)
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyOr{PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{{Buffer: d1}, {Buffer: d2}}}}).Update(calc); err != nil {
		t.Fatalf("calculator: %v", err)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyOR, trial, params(2, d1, d2)); got != 0 {
		t.Fatalf("trial PolicyOR rc=0x%03x", got)
	}
	trialAfter := policyDigest(t, tr, trial)
	if got, want := trialAfter, calc.Hash().Digest; !bytes.Equal(got, want) {
		t.Fatalf("trial digest = %x, want calculator %x", got, want)
	}

	real := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, real, ccParam(tpm2.TPMCCGetRandom)); got != 0 {
		t.Fatalf("PolicyCommandCode rc=0x%03x", got)
	}
	prior := policyDigest(t, tr, real)
	calc2, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyCommandCode{Code: tpm2.TPMCCGetRandom}).Update(calc2); err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyOr{PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{{Buffer: prior}, {Buffer: d1}}}}).Update(calc2); err != nil {
		t.Fatal(err)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyOR, real, params(2, prior, d1)); got != 0 {
		t.Fatalf("real PolicyOR rc=0x%03x", got)
	}
	realAfter := policyDigest(t, tr, real)
	if got, want := realAfter, calc2.Hash().Digest; !bytes.Equal(got, want) {
		t.Fatalf("real digest = %x, want calculator %x", got, want)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, real, ccParam(tpm2.TPMCCPCRRead)); got != value1 {
		t.Fatalf("restriction after PolicyOR rc=0x%03x, want 0x%03x", got, value1)
	}
	if got := policyDigest(t, tr, real); !bytes.Equal(got, realAfter) {
		t.Fatalf("restriction refusal changed digest to %x", got)
	}

	nine := make([][]byte, 9)
	for i := range nine {
		nine[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	trunc := append([]byte{0, 0, 0, 2}, 0, 32)
	trunc = append(trunc, d1...)
	trunc = append(trunc, 0, 32)
	trunc = append(trunc, d2[:5]...)
	bad := []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"count zero", params(0), size1},
		{"count one", params(1, d1), size1},
		{"count nine", params(9, nine...), size1},
		{"truncated digest", trunc, cmdSize},
		{"oversize digest", params(2, d1, append(d2, make([]byte, 33)...)), size1},
		{"oversize second after match", params(2, realAfter, append(d2, make([]byte, 33)...)), size1},
		{"trailing byte", append(params(2, realAfter, d1), 0), uint32(tpm2.TPMRCSize)},
		{"no matching digest", params(2, d1, d2), value1},
	}
	for _, tc := range bad {
		if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyOR, real, tc.params); got != tc.want {
			t.Fatalf("%s: rc=0x%03x, want 0x%03x", tc.name, got, tc.want)
		}
		if got := policyDigest(t, tr, real); !bytes.Equal(got, realAfter) {
			t.Fatalf("%s changed real digest to %x", tc.name, got)
		}
	}
	for _, tc := range []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"trial count one", params(1, d1), size1},
		{"trial oversize digest", params(2, d1, append(d2, make([]byte, 33)...)), size1},
		{"trial trailing", append(params(2, d1, d2), 0), uint32(tpm2.TPMRCSize)},
	} {
		if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyOR, trial, tc.params); got != tc.want {
			t.Fatalf("%s: rc=0x%03x, want 0x%03x", tc.name, got, tc.want)
		}
		if got := policyDigest(t, tr, trial); !bytes.Equal(got, trialAfter) {
			t.Fatalf("%s changed trial digest to %x", tc.name, got)
		}
	}

	// A different-length digest cannot match but must still enter the OR hash.
	mixed := tpm2.PolicyOr{PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{{Buffer: realAfter}, {Buffer: d2[:20]}}}}
	if err := mixed.Update(calc); err != nil {
		t.Fatal(err)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyOR, real, params(2, realAfter, d2[:20])); got != 0 || !bytes.Equal(policyDigest(t, tr, real), calc.Hash().Digest) {
		t.Fatalf("mixed-length policy list rc=%x", got)
	}
}
