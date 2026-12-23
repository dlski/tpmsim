package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func policyNVTestAttrs() tpm2.TPMANV {
	return tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true,
		AuthRead: true, AuthWrite: true, NoDA: true,
	}
}

func policyNVTestReadPublic(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle) tpm2.NamedHandle {
	t.Helper()
	r, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: r.NVName}
}

func policyNVTestDefine(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size int, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: attrs, DataSize: uint16(size),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	named := policyNVTestReadPublic(t, s, idx)
	if data != nil {
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: data},
		}).Execute(s.Transport()); err != nil {
			t.Fatalf("NV_Write(0x%x): %v", uint32(idx), err)
		}
		named = policyNVTestReadPublic(t, s, idx)
	}
	return named
}

func policyNVTestStartSession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE, alg tpm2.TPMAlgID) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    alg,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession(%v, %v): %v", typ, alg, err)
	}
	return r.SessionHandle
}

func policyNVTestParams(operandB []byte, offset uint16, operation tpm2.TPMEO) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(operandB)))
	p = append(p, operandB...)
	p = binary.BigEndian.AppendUint16(p, offset)
	p = binary.BigEndian.AppendUint16(p, uint16(operation))
	return p
}

// policyNVTestRC sends PolicyNV or PolicyAuthorizeNV with one empty password
// authorization for the authHandle and three raw handles.
func policyNVTestRC(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, auth, idx, ps tpm2.TPMHandle, params []byte) uint32 {
	t.Helper()
	cmd := make([]byte, 10)
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(auth))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(idx))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(ps))
	authArea := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRSPW))
	authArea = append(authArea, 0, 0) // empty nonce
	authArea = append(authArea, 0)    // attributes
	authArea = append(authArea, 0, 0) // empty password
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(authArea)))
	cmd = append(cmd, authArea...)
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	out, err := tr.Send(cmd)
	if err != nil || len(out) < 10 {
		t.Fatalf("Send(0x%x): %v, %d bytes", uint32(cc), err, len(out))
	}
	return binary.BigEndian.Uint32(out[6:10])
}

func policyNVTestRestart(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) {
	t.Helper()
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); got != 0 {
		t.Fatalf("PolicyRestart: rc=0x%03x", got)
	}
}

func policyNVTestParamRC(code tpm2.TPMRC, n int) uint32 {
	return uint32(code) | 0x40 | (uint32(n) << 8)
}

func policyNVTestCC(cc tpm2.TPMCC) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(cc))
}

func policyNVTestStepSHA256(state []byte, parts ...[]byte) []byte {
	h := sha256.New()
	h.Write(state)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func policyNVTestStepSHA384(state []byte, parts ...[]byte) []byte {
	h := sha512.New384()
	h.Write(state)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func policyNVTestArgHashSHA256(operandB []byte, offset uint16, operation tpm2.TPMEO) []byte {
	h := sha256.New()
	h.Write(operandB)
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], offset)
	h.Write(b[:])
	binary.BigEndian.PutUint16(b[:], uint16(operation))
	h.Write(b[:])
	return h.Sum(nil)
}

func policyNVTestArgHashSHA384(operandB []byte, offset uint16, operation tpm2.TPMEO) []byte {
	h := sha512.New384()
	h.Write(operandB)
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], offset)
	h.Write(b[:])
	binary.BigEndian.PutUint16(b[:], uint16(operation))
	h.Write(b[:])
	return h.Sum(nil)
}

func policyNVTestUint64(v uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, v)
}

func TestPolicyNVDigestAndTrialReal(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-nv-digest")))
	tr := s.Transport()
	zero := make([]byte, 32)
	const idx = tpm2.TPMHandle(0x01800101)

	unwritten := policyNVTestDefine(t, s, idx, policyNVTestAttrs(), 4, nil)
	trial := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA256)

	// A trial session ignores WRITTEN, the bounds and the comparison itself.
	operand := []byte{0xaa, 0xbb}
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, trial,
		policyNVTestParams(operand, 10, tpm2.TPMEOEq)); got != 0 {
		t.Fatalf("trial PolicyNV: rc=0x%03x", got)
	}
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyNV{
		NVIndex:   unwritten,
		OperandB:  tpm2.TPM2BOperand{Buffer: operand},
		Offset:    10,
		Operation: tpm2.TPMEOEq,
	}).Update(calc); err != nil {
		t.Fatalf("PolicyNV calculator: %v", err)
	}
	if got := policyDigest(t, tr, trial); !bytes.Equal(got, calc.Hash().Digest) {
		t.Fatalf("trial PolicyNV digest = %x, want calculator %x", got, calc.Hash().Digest)
	}

	// A real session refuses an unwritten index without changing its digest.
	real := policyNVTestStartSession(t, tr, tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256)
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, real,
		policyNVTestParams(operand, 0, tpm2.TPMEOEq)); got != uint32(tpm2.TPMRCNVUninitialized) {
		t.Fatalf("real PolicyNV on unwritten index: rc=0x%03x, want TPM_RC_NV_UNINITIALIZED", got)
	}
	if got := policyDigest(t, tr, real); !bytes.Equal(got, zero) {
		t.Fatalf("unwritten refusal changed digest to %x", got)
	}

	// Writing the index changes its Name because WRITTEN is in TPMS_NV_PUBLIC.
	data := []byte{0x11, 0x22, 0x33, 0x44}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: unwritten,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	written := policyNVTestReadPublic(t, s, idx)
	if bytes.Equal(written.Name.Buffer, unwritten.Name.Buffer) {
		t.Fatal("NV Name did not change when WRITTEN was set")
	}
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, real,
		policyNVTestParams([]byte{0x33, 0x44}, 2, tpm2.TPMEOEq)); got != 0 {
		t.Fatalf("real PolicyNV: rc=0x%03x", got)
	}
	argHash := policyNVTestArgHashSHA256([]byte{0x33, 0x44}, 2, tpm2.TPMEOEq)
	want := policyNVTestStepSHA256(zero, policyNVTestCC(tpm2.TPMCCPolicyNV), argHash, written.Name.Buffer)
	after := policyDigest(t, tr, real)
	if !bytes.Equal(after, want) {
		t.Fatalf("real PolicyNV digest = %x, want %x", after, want)
	}

	// Condition failure and bounds failures leave the digest untouched.
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, real,
		policyNVTestParams([]byte{0x33, 0x45}, 2, tpm2.TPMEOEq)); got != uint32(tpm2.TPMRCPolicy) {
		t.Fatalf("failed comparison rc=0x%03x, want TPM_RC_POLICY", got)
	}
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, real,
		policyNVTestParams(nil, 5, tpm2.TPMEOEq)); got != policyNVTestParamRC(tpm2.TPMRCValue, 2) {
		t.Fatalf("offset past end rc=0x%03x, want Value parameter 2", got)
	}
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, real,
		policyNVTestParams([]byte{1, 2, 3, 4, 5}, 0, tpm2.TPMEOEq)); got != policyNVTestParamRC(tpm2.TPMRCSize, 1) {
		t.Fatalf("short NV range rc=0x%03x, want Size parameter 1", got)
	}
	if got := policyDigest(t, tr, real); !bytes.Equal(got, after) {
		t.Fatalf("refusals changed digest to %x", got)
	}
}

func TestPolicyNVSessionHashSHA384(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-nv-sha384")))
	tr := s.Transport()
	const idx = tpm2.TPMHandle(0x01800102)
	named := policyNVTestDefine(t, s, idx, policyNVTestAttrs(), 4, []byte{0x12, 0x34})
	ps := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA384)
	operand := []byte{0x56, 0x78}
	offset := uint16(1)
	op := tpm2.TPMEOSignedGE
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, ps,
		policyNVTestParams(operand, offset, op)); got != 0 {
		t.Fatalf("SHA-384 trial PolicyNV: rc=0x%03x", got)
	}
	argHash := policyNVTestArgHashSHA384(operand, offset, op)
	want := policyNVTestStepSHA384(make([]byte, 48), policyNVTestCC(tpm2.TPMCCPolicyNV), argHash, named.Name.Buffer)
	got := policyDigest(t, tr, ps)
	if !bytes.Equal(got, want) {
		t.Fatalf("SHA-384 PolicyNV digest = %x, want %x", got, want)
	}
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA384)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyNV{
		NVIndex:   named,
		OperandB:  tpm2.TPM2BOperand{Buffer: operand},
		Offset:    offset,
		Operation: op,
	}).Update(calc); err != nil {
		t.Fatalf("PolicyNV SHA-384 calculator: %v", err)
	}
	if !bytes.Equal(got, calc.Hash().Digest) {
		t.Fatalf("SHA-384 PolicyNV digest = %x, calculator %x", got, calc.Hash().Digest)
	}
}

func TestPolicyNVAllEOComparisons(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-nv-eo")))
	tr := s.Transport()
	zero := make([]byte, 32)
	const idx = tpm2.TPMHandle(0x01800103)

	// op order is TPM_EO values 0x0000 through 0x000B.
	ops := []tpm2.TPMEO{
		tpm2.TPMEOEq, tpm2.TPMEONeq,
		tpm2.TPMEOSignedGT, tpm2.TPMEOUnsignedGT,
		tpm2.TPMEOSignedLT, tpm2.TPMEOUnsignedLT,
		tpm2.TPMEOSignedGE, tpm2.TPMEOUnsignedGE,
		tpm2.TPMEOSignedLE, tpm2.TPMEOUnsignedLE,
		tpm2.TPMEOBitSet, tpm2.TPMEOBitClear,
	}
	cases := []struct {
		name string
		a, b []byte
		want [12]bool
	}{
		{
			name: "negative-vs-positive",
			a:    []byte{0x80}, b: []byte{0x7f},
			want: [12]bool{false, true, false, true, true, false, false, true, true, false, false, true},
		},
		{
			name: "both-negative-reference-order",
			a:    []byte{0x80}, b: []byte{0xff},
			want: [12]bool{false, true, true, false, false, true, true, false, false, true, false, false},
		},
		{
			name: "bitset-subset",
			a:    []byte{0xf0}, b: []byte{0x30},
			want: [12]bool{false, true, false, true, true, false, false, true, true, false, true, false},
		},
		{
			name: "bitset-disjoint",
			a:    []byte{0xf0}, b: []byte{0x0f},
			want: [12]bool{false, true, false, true, true, false, false, true, true, false, false, true},
		},
		{
			name: "equal",
			a:    []byte{0x2a}, b: []byte{0x2a},
			want: [12]bool{true, false, false, false, false, false, true, true, true, true, true, false},
		},
		{
			name: "multi-byte-positive",
			a:    []byte{0x01, 0x00}, b: []byte{0x00, 0xff},
			want: [12]bool{false, true, true, true, false, false, true, true, false, false, false, true},
		},
	}

	named := policyNVTestDefine(t, s, idx, policyNVTestAttrs(), 2, cases[0].a)
	ps := policyNVTestStartSession(t, tr, tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256)
	for _, tc := range cases {
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: tc.a},
		}).Execute(tr); err != nil {
			t.Fatalf("%s NV_Write: %v", tc.name, err)
		}
		for i, op := range ops {
			policyNVTestRestart(t, tr, ps)
			gotRC := policyNVTestRC(t, tr, tpm2.TPMCCPolicyNV, tpm2.TPMRHOwner, idx, ps,
				policyNVTestParams(tc.b, 0, op))
			wantRC := uint32(0)
			if !tc.want[i] {
				wantRC = uint32(tpm2.TPMRCPolicy)
			}
			if gotRC != wantRC {
				t.Errorf("%s op 0x%04x: rc=0x%03x, want 0x%03x", tc.name, uint16(op), gotRC, wantRC)
			}
			gotDigest := policyDigest(t, tr, ps)
			if !tc.want[i] && !bytes.Equal(gotDigest, zero) {
				t.Errorf("%s op 0x%04x: failed comparison changed digest to %x", tc.name, uint16(op), gotDigest)
			}
			if tc.want[i] && bytes.Equal(gotDigest, zero) {
				t.Errorf("%s op 0x%04x: successful comparison left digest zero", tc.name, uint16(op))
			}
		}
	}
}

func TestPolicyAuthorizeNVDigestRealAndTrial(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-authorize-nv")))
	tr := s.Transport()
	zero := make([]byte, 32)
	const (
		idxApproved  = tpm2.TPMHandle(0x01800110)
		idxHashAlg   = tpm2.TPMHandle(0x01800111)
		idxBadAlg    = tpm2.TPMHandle(0x01800112)
		idxShort     = tpm2.TPMHandle(0x01800113)
		idxUnwritten = tpm2.TPMHandle(0x01800114)
		idxBogus     = tpm2.TPMHandle(0x01800115)
	)

	approved := policyNVTestStepSHA256(zero,
		policyNVTestCC(tpm2.TPMCCPolicyCommandCode), policyNVTestCC(tpm2.TPMCCGetRandom))
	content := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256))
	content = append(content, approved...)
	content = append(content, bytes.Repeat([]byte{0xaa}, 6)...) // trailing bytes are ignored
	namedApproved := policyNVTestDefine(t, s, idxApproved, policyNVTestAttrs(), 40, content)

	ps := policyNVTestStartSession(t, tr, tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps,
		policyNVTestCC(tpm2.TPMCCGetRandom)); got != 0 {
		t.Fatalf("PolicyCommandCode: rc=0x%03x", got)
	}
	if got := policyDigest(t, tr, ps); !bytes.Equal(got, approved) {
		t.Fatalf("prepared policy digest = %x, want %x", got, approved)
	}
	if got := policyNVTestRC(t, tr, tpm2.TPMCCPolicyAuthorizeNV, tpm2.TPMRHOwner,
		idxApproved, ps, nil); got != 0 {
		t.Fatalf("real PolicyAuthorizeNV: rc=0x%03x", got)
	}
	want := policyNVTestStepSHA256(zero,
		policyNVTestCC(tpm2.TPMCCPolicyAuthorizeNV), namedApproved.Name.Buffer)
	got := policyDigest(t, tr, ps)
	if !bytes.Equal(got, want) {
		t.Fatalf("PolicyAuthorizeNV digest = %x, want %x", got, want)
	}
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := (tpm2.PolicyAuthorizeNV{NVIndex: namedApproved}).Update(calc); err != nil {
		t.Fatalf("PolicyAuthorizeNV calculator: %v", err)
	}
	if !bytes.Equal(got, calc.Hash().Digest) {
		t.Fatalf("PolicyAuthorizeNV digest = %x, calculator %x", got, calc.Hash().Digest)
	}

	// A digest mismatch is VALUE and leaves the session digest unchanged.
	policyNVTestRestart(t, tr, ps)
	if gotRC := policyNVTestRC(t, tr, tpm2.TPMCCPolicyAuthorizeNV, tpm2.TPMRHOwner,
		idxApproved, ps, nil); gotRC != uint32(tpm2.TPMRCValue) {
		t.Fatalf("digest mismatch rc=0x%03x, want TPM_RC_VALUE", gotRC)
	}
	if gotDigest := policyDigest(t, tr, ps); !bytes.Equal(gotDigest, zero) {
		t.Fatalf("digest mismatch changed digest to %x", gotDigest)
	}

	// Parse the TPMT_HA in the index before checking the session hash.
	hashAlg := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA384))
	hashAlg = append(hashAlg, make([]byte, 48)...)
	policyNVTestDefine(t, s, idxHashAlg, policyNVTestAttrs(), 50, hashAlg)
	badAlg := binary.BigEndian.AppendUint16(nil, 0xffff)
	badAlg = append(badAlg, make([]byte, 64)...)
	policyNVTestDefine(t, s, idxBadAlg, policyNVTestAttrs(), 66, badAlg)
	short := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256))
	short = append(short, make([]byte, 8)...)
	policyNVTestDefine(t, s, idxShort, policyNVTestAttrs(), 10, short)
	unwritten := policyNVTestDefine(t, s, idxUnwritten, policyNVTestAttrs(), 40, nil)
	bogus := policyNVTestDefine(t, s, idxBogus, policyNVTestAttrs(), 10,
		bytes.Repeat([]byte{0xff}, 10))

	for _, tc := range []struct {
		name string
		idx  tpm2.TPMHandle
		want uint32
	}{
		{"hash mismatch", idxHashAlg, uint32(tpm2.TPMRCHash)},
		{"unknown hash", idxBadAlg, uint32(tpm2.TPMRCHash)},
		{"short digest", idxShort, uint32(tpm2.TPMRCInsufficient)},
		{"unwritten", idxUnwritten, uint32(tpm2.TPMRCNVUninitialized)},
	} {
		policyNVTestRestart(t, tr, ps)
		if gotRC := policyNVTestRC(t, tr, tpm2.TPMCCPolicyAuthorizeNV, tpm2.TPMRHOwner,
			tc.idx, ps, nil); gotRC != tc.want {
			t.Errorf("%s: rc=0x%03x, want 0x%03x", tc.name, gotRC, tc.want)
		}
		if gotDigest := policyDigest(t, tr, ps); !bytes.Equal(gotDigest, zero) {
			t.Errorf("%s changed digest to %x", tc.name, gotDigest)
		}
	}

	// A trial session skips content checks, clears the policy and hashes only
	// the NV Name, including for an unwritten index or malformed contents.
	trial := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA256)
	if gotRC := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, trial,
		policyNVTestCC(tpm2.TPMCCGetRandom)); gotRC != 0 {
		t.Fatalf("trial PolicyCommandCode: rc=0x%03x", gotRC)
	}
	if gotRC := policyNVTestRC(t, tr, tpm2.TPMCCPolicyAuthorizeNV, tpm2.TPMRHOwner,
		idxUnwritten, trial, nil); gotRC != 0 {
		t.Fatalf("trial PolicyAuthorizeNV on unwritten index: rc=0x%03x", gotRC)
	}
	wantTrial := policyNVTestStepSHA256(zero,
		policyNVTestCC(tpm2.TPMCCPolicyAuthorizeNV), unwritten.Name.Buffer)
	if gotDigest := policyDigest(t, tr, trial); !bytes.Equal(gotDigest, wantTrial) {
		t.Fatalf("trial unwritten digest = %x, want %x", gotDigest, wantTrial)
	}
	if gotRC := policyNVTestRC(t, tr, tpm2.TPMCCPolicyAuthorizeNV, tpm2.TPMRHOwner,
		idxBogus, trial, nil); gotRC != 0 {
		t.Fatalf("trial PolicyAuthorizeNV with bogus NV data: rc=0x%03x", gotRC)
	}
	wantBogus := policyNVTestStepSHA256(zero,
		policyNVTestCC(tpm2.TPMCCPolicyAuthorizeNV), bogus.Name.Buffer)
	if gotDigest := policyDigest(t, tr, trial); !bytes.Equal(gotDigest, wantBogus) {
		t.Fatalf("trial bogus-content digest = %x, want %x", gotDigest, wantBogus)
	}
}

func TestPolicyCounterTimerDigestTrialAndReal(t *testing.T) {
	now := time.Unix(1000, 0)
	s := openBasicPlatform(t,
		tpmsim.WithClock(func() time.Time { return now }),
		tpmsim.WithSeed([]byte("policy-counter-timer")))
	tr := s.Transport()
	zero := make([]byte, 32)

	trial := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA256)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, trial,
		policyNVTestCC(tpm2.TPMCCGetRandom)); got != 0 {
		t.Fatalf("trial PolicyCommandCode: rc=0x%03x", got)
	}
	prior := policyNVTestStepSHA256(zero,
		policyNVTestCC(tpm2.TPMCCPolicyCommandCode), policyNVTestCC(tpm2.TPMCCGetRandom))
	operand := []byte{0x01, 0x02, 0x03}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, trial,
		policyNVTestParams(operand, 0, tpm2.TPMEOUnsignedGT)); got != 0 {
		t.Fatalf("trial PolicyCounterTimer: rc=0x%03x", got)
	}
	argHash := policyNVTestArgHashSHA256(operand, 0, tpm2.TPMEOUnsignedGT)
	want := policyNVTestStepSHA256(prior, policyNVTestCC(tpm2.TPMCCPolicyCounterTimer), argHash)
	afterTrial := policyDigest(t, tr, trial)
	if !bytes.Equal(afterTrial, want) {
		t.Fatalf("trial PolicyCounterTimer digest = %x, want %x", afterTrial, want)
	}

	// Bounds are checked even for a trial mode and keep the digest unchanged.
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, trial,
		policyNVTestParams(nil, 26, tpm2.TPMEOEq)); got != policyNVTestParamRC(tpm2.TPMRCValue, 2) {
		t.Fatalf("offset past end rc=0x%03x, want Value parameter 2", got)
	}
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, trial,
		policyNVTestParams([]byte{0, 0}, 24, tpm2.TPMEOEq)); got != uint32(tpm2.TPMRCRange) {
		t.Fatalf("window past end rc=0x%03x, want TPM_RC_RANGE", got)
	}
	if gotDigest := policyDigest(t, tr, trial); !bytes.Equal(gotDigest, afterTrial) {
		t.Fatalf("trial bounds refusals changed digest to %x", gotDigest)
	}

	real := policyNVTestStartSession(t, tr, tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256)
	now = now.Add(5 * time.Second)
	timeOperand := policyNVTestUint64(5000)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, real,
		policyNVTestParams(timeOperand, 0, tpm2.TPMEOEq)); got != 0 {
		t.Fatalf("real PolicyCounterTimer(time): rc=0x%03x", got)
	}
	timeArg := policyNVTestArgHashSHA256(timeOperand, 0, tpm2.TPMEOEq)
	wantTime := policyNVTestStepSHA256(zero, policyNVTestCC(tpm2.TPMCCPolicyCounterTimer), timeArg)
	if gotDigest := policyDigest(t, tr, real); !bytes.Equal(gotDigest, wantTime) {
		t.Fatalf("real time digest = %x, want %x", gotDigest, wantTime)
	}

	// Advance one second; the old operand now fails the live comparison.
	now = now.Add(time.Second)
	policyNVTestRestart(t, tr, real)
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, real,
		policyNVTestParams(timeOperand, 0, tpm2.TPMEOEq)); got != uint32(tpm2.TPMRCPolicy) {
		t.Fatalf("stale time comparison rc=0x%03x, want TPM_RC_POLICY", got)
	}
	if gotDigest := policyDigest(t, tr, real); !bytes.Equal(gotDigest, zero) {
		t.Fatalf("failed time comparison changed digest to %x", gotDigest)
	}

	// Clock, resetCount, restartCount and safe occupy offsets 8, 16, 20, 24.
	for _, tc := range []struct {
		name   string
		offset uint16
		value  []byte
	}{
		{"clock", 8, policyNVTestUint64(6000)},
		{"resetCount", 16, make([]byte, 4)},
		{"restartCount", 20, make([]byte, 4)},
		{"safe", 24, []byte{1}},
	} {
		policyNVTestRestart(t, tr, real)
		if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCounterTimer, real,
			policyNVTestParams(tc.value, tc.offset, tpm2.TPMEOEq)); got != 0 {
			t.Errorf("%s PolicyCounterTimer: rc=0x%03x", tc.name, got)
			continue
		}
		arg := policyNVTestArgHashSHA256(tc.value, tc.offset, tpm2.TPMEOEq)
		want := policyNVTestStepSHA256(zero, policyNVTestCC(tpm2.TPMCCPolicyCounterTimer), arg)
		if gotDigest := policyDigest(t, tr, real); !bytes.Equal(gotDigest, want) {
			t.Errorf("%s digest = %x, want %x", tc.name, gotDigest, want)
		}
	}
}

func TestPolicyNVAndCounterTimerParamErrors(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-compare-params")))
	tr := s.Transport()
	const idx = tpm2.TPMHandle(0x01800120)
	policyNVTestDefine(t, s, idx, policyNVTestAttrs(), 4, []byte{0, 0, 0, 0})
	nvPS := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA256)
	ctPS := policyNVTestStartSession(t, tr, tpm2.TPMSETrial, tpm2.TPMAlgSHA256)
	zero := make([]byte, 32)

	trailing := append(policyNVTestParams(nil, 0, tpm2.TPMEOEq), 0x00)
	cases := []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"truncated operand size", []byte{0x00}, policyNVTestParamRC(tpm2.TPMRCInsufficient, 1)},
		{"truncated operand data", []byte{0x00, 0x02, 0xaa}, policyNVTestParamRC(tpm2.TPMRCInsufficient, 1)},
		{"oversized operand", []byte{0x00, 0x41}, policyNVTestParamRC(tpm2.TPMRCSize, 1)},
		{"truncated offset", []byte{0x00, 0x00, 0x00}, policyNVTestParamRC(tpm2.TPMRCInsufficient, 2)},
		{"truncated operation", []byte{0x00, 0x00, 0x00, 0x00, 0x00}, policyNVTestParamRC(tpm2.TPMRCInsufficient, 3)},
		{"invalid operation", policyNVTestParams(nil, 0, tpm2.TPMEO(0x000c)), policyNVTestParamRC(tpm2.TPMRCValue, 3)},
		{"trailing byte", trailing, uint32(tpm2.TPMRCSize)},
	}
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCPolicyNV, tpm2.TPMCCPolicyCounterTimer} {
		ps := nvPS
		if cc == tpm2.TPMCCPolicyCounterTimer {
			ps = ctPS
		}
		for _, tc := range cases {
			var got uint32
			if cc == tpm2.TPMCCPolicyNV {
				got = policyNVTestRC(t, tr, cc, tpm2.TPMRHOwner, idx, ps, tc.params)
			} else {
				got = rawPolicyRC(t, tr, cc, ps, tc.params)
			}
			if got != tc.want {
				t.Errorf("0x%x %s: rc=0x%03x, want 0x%03x", uint32(cc), tc.name, got, tc.want)
			}
			if gotDigest := policyDigest(t, tr, ps); !bytes.Equal(gotDigest, zero) {
				t.Errorf("0x%x %s changed digest to %x", uint32(cc), tc.name, gotDigest)
			}
		}
	}
}
