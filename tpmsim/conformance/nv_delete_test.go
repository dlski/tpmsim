package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func openNVDeleteTPM(t *testing.T, trace int) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(tpmsim.WithSeed([]byte("nv-delete-test")), tpmsim.WithMaxSessions(10))
	if trace > 0 {
		b.Trace(trace)
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openNVDeleteDefaultTPM(t *testing.T) *tpmsim.TPM {
	t.Helper()
	s, err := tpmsim.NewBuilder().With(tpmsim.WithSeed([]byte("nv-delete-default"))).Open()
	if err != nil {
		t.Fatalf("Open default profile: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nvDeletePolicyCommandDigest(t *testing.T, cc tpm2.TPMCC) []byte {
	t.Helper()
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewPolicyCalculator: %v", err)
	}
	if err := (tpm2.PolicyCommandCode{Code: cc}).Update(calc); err != nil {
		t.Fatalf("PolicyCommandCode.Update: %v", err)
	}
	return append([]byte(nil), calc.Hash().Digest...)
}

func nvDeletePolicyAuthValueDigest(t *testing.T) []byte {
	t.Helper()
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewPolicyCalculator: %v", err)
	}
	if err := (tpm2.PolicyAuthValue{}).Update(calc); err != nil {
		t.Fatalf("PolicyAuthValue.Update: %v", err)
	}
	return append([]byte(nil), calc.Hash().Digest...)
}

func nvDeleteErrCode(t *testing.T, err error) uint32 {
	t.Helper()
	if err == nil {
		return 0
	}
	var code tpm2.TPMRC
	if !errors.As(err, &code) {
		t.Fatalf("%v is not a TPM_RC", err)
	}
	return uint32(code)
}

func nvDeleteDefine(
	s *tpmsim.TPM,
	idx, authHandle tpm2.TPMHandle,
	attrs tpm2.TPMANV,
	policy []byte,
	size int,
	auth []byte,
) error {
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: attrs,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		DataSize:   uint16(size),
	}
	_, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: authHandle, Auth: tpm2.PasswordAuth(nil)},
		Auth:       tpm2.TPM2BAuth{Buffer: append([]byte(nil), auth...)},
		PublicInfo: tpm2.New2B(pub),
	}).Execute(s.Transport())
	return err
}

func nvDeleteNamed(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle) tpm2.NamedHandle {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func nvDeleteMustDefine(
	t *testing.T,
	s *tpmsim.TPM,
	idx, authHandle tpm2.TPMHandle,
	attrs tpm2.TPMANV,
	policy []byte,
	size int,
) tpm2.NamedHandle {
	t.Helper()
	if err := nvDeleteDefine(s, idx, authHandle, attrs, policy, size, nil); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	return nvDeleteNamed(t, s, idx)
}

func nvDeleteExists(s *tpmsim.TPM, idx tpm2.TPMHandle) bool {
	_, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	return err == nil
}

type nvDeleteAuth struct {
	handle tpm2.TPMHandle
	nonce  []byte
	attrs  uint8
	auth   []byte
}

func nvDeleteRaw(
	t *testing.T,
	s *tpmsim.TPM,
	cc tpm2.TPMCC,
	handles []tpm2.TPMHandle,
	auths []nvDeleteAuth,
	params []byte,
) (uint32, []byte) {
	t.Helper()
	var body []byte
	for _, h := range handles {
		body = binary.BigEndian.AppendUint32(body, uint32(h))
	}
	var authArea []byte
	for _, a := range auths {
		authArea = binary.BigEndian.AppendUint32(authArea, uint32(a.handle))
		authArea = binary.BigEndian.AppendUint16(authArea, uint16(len(a.nonce)))
		authArea = append(authArea, a.nonce...)
		authArea = append(authArea, a.attrs)
		authArea = binary.BigEndian.AppendUint16(authArea, uint16(len(a.auth)))
		authArea = append(authArea, a.auth...)
	}
	body = binary.BigEndian.AppendUint32(body, uint32(len(authArea)))
	body = append(body, authArea...)
	body = append(body, params...)

	cmd := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	copy(cmd[10:], body)

	rsp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("Send(0x%x) returned %d bytes", uint32(cc), len(rsp))
	}
	if size := int(binary.BigEndian.Uint32(rsp[2:6])); size != len(rsp) {
		t.Fatalf("Send(0x%x) response size %d, got %d bytes", uint32(cc), size, len(rsp))
	}
	return binary.BigEndian.Uint32(rsp[6:10]), append([]byte(nil), rsp[10:]...)
}

func nvDeleteStartPolicy(t *testing.T, s *tpmsim.TPM) tpm2.TPMHandle {
	t.Helper()
	rsp, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x31}, 32)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return rsp.SessionHandle
}

func nvDeleteCommandPolicy(t *testing.T, s *tpmsim.TPM, cc tpm2.TPMCC) tpm2.TPMHandle {
	t.Helper()
	ps := nvDeleteStartPolicy(t, s)
	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: cc}).Execute(s.Transport()); err != nil {
		t.Fatalf("PolicyCommandCode: %v", err)
	}
	return ps
}

func nvDeletePolicyAuth(ps tpm2.TPMHandle) nvDeleteAuth {
	return nvDeleteAuth{handle: ps, nonce: bytes.Repeat([]byte{0x44}, 32)}
}

func nvDeletePasswordAuth(h tpm2.TPMHandle) nvDeleteAuth {
	return nvDeleteAuth{handle: tpm2.TPMRSPW}
}

func nvDeleteLastRecord(t *testing.T, s *tpmsim.TPM, cc tpm2.TPMCC) inspect.Record {
	t.Helper()
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	for i := len(page.Records) - 1; i >= 0; i-- {
		if page.Records[i].Command == uint32(cc) {
			return page.Records[i]
		}
	}
	t.Fatalf("trace has no record for command 0x%x", uint32(cc))
	return inspect.Record{}
}

func nvDeleteHasUndefinedEffect(rec inspect.Record, idx tpm2.TPMHandle) bool {
	for _, effect := range rec.Effects {
		if effect.Kind == inspect.EffectNVUndefined && effect.NVIndex == uint32(idx) {
			return true
		}
	}
	return false
}

func TestNVDeleteDefinePolicyChecks(t *testing.T) {
	s := openNVDeleteTPM(t, 0)
	const (
		ownerPolicyDelete = tpm2.TPMHandle(0x01500301)
		platformNoCreate  = tpm2.TPMHandle(0x01500302)
		shortPolicy       = tpm2.TPMHandle(0x01500303)
		oversizeAuthIdx   = tpm2.TPMHandle(0x01500304)
		validPolicyDelete = tpm2.TPMHandle(0x01500305)
	)
	policy := nvDeletePolicyCommandDigest(t, tpm2.TPMCCNVUndefineSpaceSpecial)
	policyAttrs := tpm2.TPMANV{
		PlatformCreate: true, PolicyDelete: true, NoDA: true,
		PPRead: true, PPWrite: true,
	}
	wantAttrs2 := uint32(tpm2.TPMRCAttributes) | 0x40 | (2 << 8)
	wantSize1 := uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8)
	wantSize2 := uint32(tpm2.TPMRCSize) | 0x40 | (2 << 8)

	for _, tc := range []struct {
		name       string
		idx        tpm2.TPMHandle
		authHandle tpm2.TPMHandle
		attrs      tpm2.TPMANV
		policy     []byte
		auth       []byte
		want       uint32
	}{
		{
			"owner cannot define POLICY_DELETE",
			ownerPolicyDelete, tpm2.TPMRHOwner,
			tpm2.TPMANV{PolicyDelete: true, NoDA: true}, policy, nil,
			wantAttrs2,
		},
		{
			"platform POLICY_DELETE needs PLATFORMCREATE",
			platformNoCreate, tpm2.TPMRHPlatform,
			tpm2.TPMANV{PolicyDelete: true, NoDA: true}, policy, nil,
			wantAttrs2,
		},
		{
			"authPolicy must match NameAlg size",
			shortPolicy, tpm2.TPMRHPlatform,
			policyAttrs, policy[:31], nil,
			wantSize2,
		},
		{
			"authValue is bounded by NameAlg",
			oversizeAuthIdx, tpm2.TPMRHPlatform,
			tpm2.TPMANV{PlatformCreate: true, NoDA: true, PPRead: true, PPWrite: true},
			nil, bytes.Repeat([]byte{0x5a}, 33),
			wantSize1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := nvDeleteDefine(s, tc.idx, tc.authHandle, tc.attrs, tc.policy, 4, tc.auth)
			if got := nvDeleteErrCode(t, err); got != tc.want {
				t.Fatalf("NV_DefineSpace rc=0x%x, want 0x%x", got, tc.want)
			}
			if nvDeleteExists(s, tc.idx) {
				t.Fatal("refused definition allocated an index")
			}
		})
	}

	// POLICY_DELETE requires a platform-created index.
	nvDeleteMustDefine(t, s, validPolicyDelete, tpm2.TPMRHPlatform, policyAttrs, policy, 8)
	if !nvDeleteExists(s, validPolicyDelete) {
		t.Fatal("valid platform POLICY_DELETE index is missing")
	}

	// The enrollment profile has no NV_UndefineSpaceSpecial command.
	def := openNVDeleteDefaultTPM(t)
	err := nvDeleteDefine(def, 0x01500306, tpm2.TPMRHOwner,
		tpm2.TPMANV{PolicyDelete: true, NoDA: true}, policy, 4, nil)
	if got := nvDeleteErrCode(t, err); got != wantAttrs2 {
		t.Fatalf("default profile POLICY_DELETE rc=0x%x, want 0x%x", got, wantAttrs2)
	}
	if nvDeleteExists(def, 0x01500306) {
		t.Fatal("default profile allocated a POLICY_DELETE index")
	}

	// Ordinary undefine refuses POLICY_DELETE under either hierarchy authority.
	wantAttrsHandle2 := uint32(tpm2.TPMRCAttributes) | (2 << 8)
	for _, auth := range []tpm2.TPMHandle{tpm2.TPMRHPlatform, tpm2.TPMRHOwner} {
		rc, _ := nvDeleteRaw(t, s, tpm2.TPMCCNVUndefineSpace,
			[]tpm2.TPMHandle{auth, validPolicyDelete},
			[]nvDeleteAuth{nvDeletePasswordAuth(auth)}, nil)
		if rc != wantAttrsHandle2 {
			t.Fatalf("ordinary undefine with auth 0x%x rc=0x%x, want 0x%x", uint32(auth), rc, wantAttrsHandle2)
		}
	}
	if !nvDeleteExists(s, validPolicyDelete) {
		t.Fatal("ordinary undefine removed a POLICY_DELETE index")
	}
}

func TestNVDeleteSpecialPositiveAndTrace(t *testing.T) {
	s := openNVDeleteTPM(t, 64)
	const (
		specialIdx  = tpm2.TPMHandle(0x01500311)
		ordinaryIdx = tpm2.TPMHandle(0x01500312)
	)
	policy := nvDeletePolicyCommandDigest(t, tpm2.TPMCCNVUndefineSpaceSpecial)
	// Deliberately omit POLICYREAD and POLICYWRITE: ADMIN role availability
	// depends on the policy and command code, not a read/write direction bit.
	attrs := tpm2.TPMANV{
		PlatformCreate: true, PolicyDelete: true, NoDA: true,
		PPRead: true, PPWrite: true,
	}
	named := nvDeleteMustDefine(t, s, specialIdx, tpm2.TPMRHPlatform, attrs, policy, 8)

	platform := tpm2.AuthHandle{Handle: tpm2.TPMRHPlatform, Auth: tpm2.PasswordAuth(nil)}
	if _, err := (tpm2.NVWrite{
		AuthHandle: platform, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("delete!")},
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	read, err := (tpm2.NVRead{AuthHandle: platform, NVIndex: named, Size: 7}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_Read: %v", err)
	}
	if !bytes.Equal(read.Data.Buffer, []byte("delete!")) {
		t.Fatalf("NV_Read = %q, want delete!", read.Data.Buffer)
	}

	ps := nvDeleteCommandPolicy(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)
	rc, _ := nvDeleteRaw(t, s, tpm2.TPMCCNVUndefineSpaceSpecial,
		[]tpm2.TPMHandle{specialIdx, tpm2.TPMRHPlatform},
		[]nvDeleteAuth{nvDeletePolicyAuth(ps), nvDeletePasswordAuth(tpm2.TPMRHPlatform)}, nil)
	if rc != 0 {
		t.Fatalf("NV_UndefineSpaceSpecial rc=0x%x, want success", rc)
	}
	rec := nvDeleteLastRecord(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)
	if rec.RC != 0 || !nvDeleteHasUndefinedEffect(rec, specialIdx) {
		t.Fatalf("special delete trace = %+v, want success and nv_undefined effect", rec)
	}
	if nvDeleteExists(s, specialIdx) {
		t.Fatal("special delete left the index defined")
	}
	// Re-defining the same handle succeeds only after the index was removed.
	nvDeleteMustDefine(t, s, specialIdx, tpm2.TPMRHPlatform, attrs, policy, 8)

	// Ordinary platform-created deletion still works and is traced.
	ordinaryAttrs := tpm2.TPMANV{PlatformCreate: true, NoDA: true, PPRead: true, PPWrite: true}
	nvDeleteMustDefine(t, s, ordinaryIdx, tpm2.TPMRHPlatform, ordinaryAttrs, nil, 4)
	rc, _ = nvDeleteRaw(t, s, tpm2.TPMCCNVUndefineSpace,
		[]tpm2.TPMHandle{tpm2.TPMRHPlatform, ordinaryIdx},
		[]nvDeleteAuth{nvDeletePasswordAuth(tpm2.TPMRHPlatform)}, nil)
	if rc != 0 {
		t.Fatalf("NV_UndefineSpace rc=0x%x, want success", rc)
	}
	ordRec := nvDeleteLastRecord(t, s, tpm2.TPMCCNVUndefineSpace)
	if ordRec.RC != 0 || !nvDeleteHasUndefinedEffect(ordRec, ordinaryIdx) {
		t.Fatalf("ordinary delete trace = %+v, want success and nv_undefined effect", ordRec)
	}
	if nvDeleteExists(s, ordinaryIdx) {
		t.Fatal("ordinary delete left the platform-created index defined")
	}
}

func TestNVDeleteSpecialRefusals(t *testing.T) {
	s := openNVDeleteTPM(t, 64)
	const (
		ordinaryIdx = tpm2.TPMHandle(0x01500321)
		missingIdx  = tpm2.TPMHandle(0x01500322)
		wrongCmdIdx = tpm2.TPMHandle(0x01500323)
		noCmdIdx    = tpm2.TPMHandle(0x01500324)
		passwordIdx = tpm2.TPMHandle(0x01500325)
		validIdx    = tpm2.TPMHandle(0x01500326)
	)
	specialPolicy := nvDeletePolicyCommandDigest(t, tpm2.TPMCCNVUndefineSpaceSpecial)
	wrongPolicy := nvDeletePolicyCommandDigest(t, tpm2.TPMCCGetRandom)
	authValuePolicy := nvDeletePolicyAuthValueDigest(t)

	ordinaryAttrs := tpm2.TPMANV{
		PlatformCreate: true, NoDA: true,
		PPRead: true, PPWrite: true, PolicyRead: true,
	}
	policyAttrs := tpm2.TPMANV{
		PlatformCreate: true, PolicyDelete: true, NoDA: true,
		PPRead: true, PPWrite: true, PolicyRead: true,
	}

	nvDeleteMustDefine(t, s, ordinaryIdx, tpm2.TPMRHPlatform, ordinaryAttrs, specialPolicy, 4)
	nvDeleteMustDefine(t, s, wrongCmdIdx, tpm2.TPMRHPlatform, policyAttrs, wrongPolicy, 4)
	nvDeleteMustDefine(t, s, noCmdIdx, tpm2.TPMRHPlatform, policyAttrs, authValuePolicy, 4)
	nvDeleteMustDefine(t, s, passwordIdx, tpm2.TPMRHPlatform, policyAttrs, specialPolicy, 4)
	nvDeleteMustDefine(t, s, validIdx, tpm2.TPMRHPlatform, policyAttrs, specialPolicy, 4)

	wantAttrs1 := uint32(tpm2.TPMRCAttributes) | (1 << 8)
	wantHandle1 := uint32(tpm2.TPMRCHandle) | (1 << 8)
	wantValue2 := uint32(tpm2.TPMRCValue) | (2 << 8)
	isRC := func(got uint32, want tpm2.TPMRC) bool { return tpm2.TPMRC(got).Is(want) }

	cases := []struct {
		name        string
		idx         tpm2.TPMHandle
		platform    tpm2.TPMHandle
		auths       []nvDeleteAuth
		params      []byte
		wantExact   *uint32
		wantBase    tpm2.TPMRC
		wantMissing bool
	}{
		{
			"index without POLICY_DELETE",
			ordinaryIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, &wantAttrs1, 0, false,
		},
		{
			"missing index",
			missingIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, &wantHandle1, 0, true,
		},
		{
			"platform handle wrong type",
			validIdx, tpm2.TPMRHOwner,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)),
				nvDeletePasswordAuth(tpm2.TPMRHOwner),
			},
			nil, &wantValue2, 0, false,
		},
		{
			"policy digest mismatch",
			validIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCGetRandom)),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, nil, tpm2.TPMRCPolicyFail, false,
		},
		{
			"policy command code mismatch",
			wrongCmdIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCGetRandom)),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, nil, tpm2.TPMRCPolicyCC, false,
		},
		{
			"ADMIN policy without command code",
			noCmdIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				func() nvDeleteAuth {
					ps := nvDeleteStartPolicy(t, s)
					if _, err := (tpm2.PolicyAuthValue{PolicySession: ps}).Execute(s.Transport()); err != nil {
						t.Fatalf("PolicyAuthValue: %v", err)
					}
					return nvDeletePolicyAuth(ps)
				}(),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, nil, tpm2.TPMRCPolicyFail, false,
		},
		{
			"ADMIN role rejects password",
			passwordIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePasswordAuth(passwordIdx),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			nil, nil, tpm2.TPMRCAuthType, false,
		},
		{
			"trailing parameter",
			validIdx, tpm2.TPMRHPlatform,
			[]nvDeleteAuth{
				nvDeletePolicyAuth(nvDeleteCommandPolicy(t, s, tpm2.TPMCCNVUndefineSpaceSpecial)),
				nvDeletePasswordAuth(tpm2.TPMRHPlatform),
			},
			[]byte{0}, nil, tpm2.TPMRCSize, false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, _ := nvDeleteRaw(t, s, tpm2.TPMCCNVUndefineSpaceSpecial,
				[]tpm2.TPMHandle{tc.idx, tc.platform}, tc.auths, tc.params)
			if rc == 0 {
				t.Fatalf("NV_UndefineSpaceSpecial succeeded, want refusal")
			}
			if tc.wantExact != nil && rc != *tc.wantExact {
				t.Fatalf("rc=0x%x, want 0x%x", rc, *tc.wantExact)
			}
			if tc.wantBase != 0 && !isRC(rc, tc.wantBase) {
				t.Fatalf("rc=0x%x, want TPM_RC 0x%x", rc, uint32(tc.wantBase))
			}
			if tc.wantMissing {
				if nvDeleteExists(s, tc.idx) {
					t.Fatal("refused command created the missing index")
				}
			} else if !nvDeleteExists(s, tc.idx) {
				t.Fatal("refused command removed the index")
			}
		})
	}

	// Refused commands must not emit a successful deletion effect.
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	for _, rec := range page.Records {
		if rec.RC == 0 && rec.Command == uint32(tpm2.TPMCCNVUndefineSpaceSpecial) {
			t.Fatalf("trace recorded a successful special delete during refusals: %+v", rec)
		}
	}
}
