package tpmsim

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func hierarchyTestOpen(t *testing.T, opts ...Option) *TPM {
	t.Helper()
	all := append([]Option{WithSeed([]byte("hierarchy-test"))}, opts...)
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, all...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func hierarchyTestRawRC(t *testing.T, s *TPM, cc tpm2.TPMCC, authHandle tpm2.TPMHandle, auth, params []byte) tpm2.TPMRC {
	t.Helper()
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(authHandle))

	var area []byte
	area = binary.BigEndian.AppendUint32(area, uint32(tpm2.TPMRSPW))
	area = append(area, 0, 0) // empty nonce
	area = append(area, 0)    // attributes
	area = binary.BigEndian.AppendUint16(area, uint16(len(auth)))
	area = append(area, auth...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(area)))
	body = append(body, area...)
	body = append(body, params...)

	cmd := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	copy(cmd[10:], body)
	out, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(out) < 10 {
		t.Fatalf("Send(0x%x) returned %d bytes", uint32(cc), len(out))
	}
	return tpm2.TPMRC(binary.BigEndian.Uint32(out[6:10]))
}

func hierarchyTestPolicyParams(policy []byte, alg tpm2.TPMAlgID) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(policy)))
	p = append(p, policy...)
	return binary.BigEndian.AppendUint16(p, uint16(alg))
}

func hierarchyTestControlParams(enable tpm2.TPMHandle, state byte) []byte {
	p := binary.BigEndian.AppendUint32(nil, uint32(enable))
	return append(p, state)
}

func hierarchyTestChangeAuth(s *TPM, h tpm2.TPMHandle, auth, newAuth []byte) error {
	cmd := tpm2.HierarchyChangeAuth{
		AuthHandle: h,
		NewAuth:    tpm2.TPM2BAuth{Buffer: newAuth},
	}
	if len(auth) != 0 {
		cmd.AuthHandle = tpm2.AuthHandle{Handle: h, Auth: tpm2.PasswordAuth(auth)}
	}
	_, err := cmd.Execute(s.Transport())
	return err
}

func hierarchyTestStartPolicy(t *testing.T, s *TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return r.SessionHandle
}

func hierarchyTestFlush(t *testing.T, s *TPM, h tpm2.TPMHandle) {
	t.Helper()
	if _, err := (tpm2.FlushContext{FlushHandle: h}).Execute(s.Transport()); err != nil {
		t.Fatalf("FlushContext(%#x): %v", uint32(h), err)
	}
}

func hierarchyTestSecretDigest(t *testing.T, s *TPM, h tpm2.TPMHandle, auth []byte) []byte {
	t.Helper()
	ps := hierarchyTestStartPolicy(t, s, tpm2.TPMSETrial)
	defer hierarchyTestFlush(t, s, ps)
	cmd := tpm2.PolicySecret{AuthHandle: h, PolicySession: ps}
	if len(auth) != 0 {
		cmd.AuthHandle = tpm2.AuthHandle{Handle: h, Auth: tpm2.PasswordAuth(auth)}
	}
	if _, err := cmd.Execute(s.Transport()); err != nil {
		t.Fatalf("PolicySecret: %v", err)
	}
	d, err := (tpm2.PolicyGetDigest{PolicySession: ps}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	return append([]byte(nil), d.PolicyDigest.Buffer...)
}

type hierarchyTestPolicyAuth struct {
	handle tpm2.TPMHandle
	nonce  tpm2.TPM2BNonce
}

func (a *hierarchyTestPolicyAuth) Init(transport.TPM) error           { return nil }
func (a *hierarchyTestPolicyAuth) CleanupFailure(transport.TPM) error { return nil }
func (a *hierarchyTestPolicyAuth) NonceTPM() tpm2.TPM2BNonce          { return a.nonce }
func (a *hierarchyTestPolicyAuth) NewNonceCaller() error              { return nil }
func (a *hierarchyTestPolicyAuth) IsEncryption() bool                 { return false }
func (a *hierarchyTestPolicyAuth) IsDecryption() bool                 { return false }
func (a *hierarchyTestPolicyAuth) Encrypt([]byte) error               { return nil }
func (a *hierarchyTestPolicyAuth) Decrypt([]byte) error               { return nil }
func (a *hierarchyTestPolicyAuth) Handle() tpm2.TPMHandle             { return a.handle }
func (a *hierarchyTestPolicyAuth) Authorize(tpm2.TPMCC, []byte, []byte, []tpm2.TPM2BName, int) (*tpm2.TPMSAuthCommand, error) {
	return &tpm2.TPMSAuthCommand{
		Handle:        a.handle,
		Nonce:         tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x22}, 32)},
		Attributes:    tpm2.TPMASession{ContinueSession: true},
		Authorization: tpm2.TPM2BData{},
	}, nil
}
func (a *hierarchyTestPolicyAuth) Validate(_ tpm2.TPMRC, _ tpm2.TPMCC, _ []byte, _ []tpm2.TPM2BName, _ int, rsp *tpm2.TPMSAuthResponse) error {
	if rsp != nil {
		a.nonce = rsp.Nonce
	}
	return nil
}

func hierarchyTestStartupZero(h hierarchyStartup) bool {
	return !h.DisableOwner && !h.DisableEndorsement && !h.DisablePlatform && !h.DisablePlatformNV &&
		len(h.PlatformAuth) == 0 && len(h.PlatformPolicy) == 0 && h.PlatformPolicyAlg == 0
}

func hierarchyTestCreatePrimary(t *testing.T, s *TPM, h tpm2.TPMHandle, auth []byte) *tpm2.CreatePrimaryResponse {
	t.Helper()
	cmd := tpm2.CreatePrimary{
		PrimaryHandle: h,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}
	if len(auth) != 0 {
		cmd.PrimaryHandle = tpm2.AuthHandle{Handle: h, Auth: tpm2.PasswordAuth(auth)}
	}
	r, err := cmd.Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary(%#x): %v", uint32(h), err)
	}
	return r
}

func TestHierarchyStateAndHelpers(t *testing.T) {
	var zero hierarchyState
	if !zero.valid() {
		t.Fatal("zero hierarchyState is not valid")
	}
	bad := hierarchyState{OwnerAuth: make([]byte, maxDigestSize+1)}
	if bad.valid() {
		t.Fatal("oversize hierarchy auth reported valid")
	}
	if (hierarchyState{OwnerPolicy: make([]byte, 32)}).valid() {
		t.Fatal("policy without hash algorithm reported valid")
	}
	if !(hierarchyState{OwnerPolicy: make([]byte, 32), OwnerPolicyAlg: tpm2.TPMAlgSHA256}).valid() {
		t.Fatal("SHA-256 hierarchy policy reported invalid")
	}
	if (hierarchyState{OwnerPolicyAlg: tpm2.TPMAlgSHA256}).valid() {
		t.Fatal("empty SHA-256 hierarchy policy reported valid")
	}
	if !(hierarchyState{OwnerPolicyAlg: tpm2.TPMAlgNull}).valid() {
		t.Fatal("null hierarchy policy reported invalid")
	}

	s := hierarchyTestOpen(t)
	if s.device.hier.clearDisabled() {
		t.Fatal("clear is disabled on a fresh TPM")
	}
	for _, h := range []tpm2.TPMHandle{
		tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform,
		tpm2.TPMRHPlatformNV, tpm2.TPMRHLockout, tpm2.TPMRHNull,
	} {
		if !s.startup.hier.enabled(h) {
			t.Fatalf("hierarchy %#x is not enabled at startup", uint32(h))
		}
	}
	if s.startup.hier.enabled(0x80000000) {
		t.Fatal("object handle reported as a hierarchy")
	}
	s.startup.hier = hierarchyStartup{
		DisableOwner: true, DisableEndorsement: true,
		DisablePlatform: true, DisablePlatformNV: true,
	}
	for _, h := range []tpm2.TPMHandle{
		tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV,
	} {
		if s.startup.hier.enabled(h) {
			t.Fatalf("disabled hierarchy %#x reported enabled", uint32(h))
		}
		if ent, ok := s.hierarchyEntity(h); ok || ent != nil {
			t.Fatalf("disabled hierarchy %#x still resolves an entity", uint32(h))
		}
	}
	if !s.startup.hier.enabled(tpm2.TPMRHLockout) || !s.startup.hier.enabled(tpm2.TPMRHNull) {
		t.Fatal("lockout or null hierarchy was disabled")
	}
	if ent, ok := s.hierarchyEntity(tpm2.TPMRHLockout); !ok || ent == nil {
		t.Fatal("lockout hierarchy entity missing")
	} else if ent.da {
		t.Fatal("lockout hierarchy must remain reachable for recovery")
	}
}

func TestHierarchyStateOwners(t *testing.T) {
	var persistent hierarchyState
	persistent.setClearDisabled(true)
	if !persistent.clearDisabled() || !persistent.configured() {
		t.Fatal("persistent clear control not owned by hierarchyState")
	}
	for _, h := range []tpm2.TPMHandle{tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHLockout} {
		auth := []byte{byte(h & 0xff), 1}
		policy := make([]byte, 32)
		policy[0] = byte(h & 0xff)
		persistent.setAuth(h, auth)
		persistent.setPolicy(h, policy, tpm2.TPMAlgSHA256)
		if !persistent.valid() {
			t.Fatalf("hierarchy %#x state invalid after update", uint32(h))
		}
	}
	if !bytes.Equal(persistent.OwnerAuth, []byte{byte(tpm2.TPMRHOwner & 0xff), 1}) ||
		!bytes.Equal(persistent.EndorsementAuth, []byte{byte(tpm2.TPMRHEndorsement & 0xff), 1}) ||
		!bytes.Equal(persistent.LockoutAuth, []byte{byte(tpm2.TPMRHLockout & 0xff), 1}) {
		t.Fatal("persistent auth update touched another slot")
	}
	if persistent.OwnerPolicyAlg != tpm2.TPMAlgSHA256 || persistent.EndorsementPolicyAlg != tpm2.TPMAlgSHA256 ||
		persistent.LockoutPolicyAlg != tpm2.TPMAlgSHA256 {
		t.Fatal("persistent policy alg update touched another slot")
	}
	if persistent.OwnerPolicy[0] != byte(tpm2.TPMRHOwner&0xff) ||
		persistent.EndorsementPolicy[0] != byte(tpm2.TPMRHEndorsement&0xff) ||
		persistent.LockoutPolicy[0] != byte(tpm2.TPMRHLockout&0xff) {
		t.Fatal("persistent policy update touched another slot")
	}

	startup := hierarchyStartup{}
	for _, h := range []tpm2.TPMHandle{tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV} {
		if !startup.enabled(h) {
			t.Fatalf("hierarchy %#x disabled at startup zero", uint32(h))
		}
		startup.setEnabled(h, false)
		if startup.enabled(h) {
			t.Fatalf("hierarchy %#x not disabled", uint32(h))
		}
		for _, other := range []tpm2.TPMHandle{tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV} {
			if other != h && !startup.enabled(other) {
				t.Fatalf("disabling %#x changed %#x", uint32(h), uint32(other))
			}
		}
		startup.setEnabled(h, true)
		if !startup.enabled(h) {
			t.Fatalf("hierarchy %#x not re-enabled", uint32(h))
		}
	}
	if !startup.enabled(tpm2.TPMRHLockout) || !startup.enabled(tpm2.TPMRHNull) || startup.enabled(0x80000000) {
		t.Fatal("startup hierarchy handle classification changed")
	}
	platformAuth := []byte{1, 2}
	platformPolicy := make([]byte, 32)
	startup.setPlatformAuth(platformAuth)
	startup.setPlatformPolicy(platformPolicy, tpm2.TPMAlgSHA256)
	if !bytes.Equal(startup.PlatformAuth, platformAuth) || !bytes.Equal(startup.PlatformPolicy, platformPolicy) ||
		startup.PlatformPolicyAlg != tpm2.TPMAlgSHA256 {
		t.Fatal("platform authority not stored on hierarchyStartup")
	}
}

func TestHierarchyChangeAuthTyped(t *testing.T) {
	s := hierarchyTestOpen(t)
	tr := s.Transport()
	persistent := []struct {
		h    tpm2.TPMHandle
		pass []byte
	}{
		{tpm2.TPMRHOwner, []byte("owner-pass")},
		{tpm2.TPMRHEndorsement, []byte("endorsement-pass")},
		{tpm2.TPMRHLockout, []byte("lockout-pass")},
	}
	for _, tc := range persistent {
		if err := hierarchyTestChangeAuth(s, tc.h, nil, tc.pass); err != nil {
			t.Fatalf("HierarchyChangeAuth(%#x): %v", uint32(tc.h), err)
		}
		if tc.h == tpm2.TPMRHLockout {
			if err := hierarchyTestChangeAuth(s, tc.h, nil, []byte("wrong")); !errors.Is(err, tpm2.TPMRCAuthFail) {
				t.Fatal(err)
			}
			if err := hierarchyTestChangeAuth(s, tc.h, tc.pass, []byte("next")); !errors.Is(err, tpm2.TPMRCLockout) {
				t.Fatal(err)
			}
			s.device.da.advance(lockoutRecoveryMS, s.device.daConfig.limits(), s.profile.platform)
		} else if err := hierarchyTestChangeAuth(s, tc.h, nil, []byte("wrong")); !errors.Is(err, tpm2.TPMRCBadAuth) {
			t.Fatalf("HierarchyChangeAuth(%#x) without current auth: %v, want BAD_AUTH", uint32(tc.h), err)
		}
		if err := hierarchyTestChangeAuth(s, tc.h, tc.pass, []byte("next")); err != nil {
			t.Fatalf("HierarchyChangeAuth(%#x) with current auth: %v", uint32(tc.h), err)
		}
	}
	oversize := tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth([]byte("next"))},
		NewAuth:    tpm2.TPM2BAuth{Buffer: make([]byte, maxDigestSize+1)},
	}
	if _, err := oversize.Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("oversize newAuth: %v, want TPM_RC_SIZE", err)
	}

	// Platform authority is reset-scoped; persistent authorities survive Reset.
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, nil, []byte("platform-pass")); err != nil {
		t.Fatalf("HierarchyChangeAuth(PLATFORM): %v", err)
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, nil, []byte("other")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("platform auth without current password: %v", err)
	}
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if ent, ok := s.hierarchyEntity(tpm2.TPMRHPlatform); !ok || len(ent.auth) != 0 {
		t.Fatal("Reset did not clear platform auth")
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, []byte("platform-pass"), []byte("again")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("old platform auth accepted after Reset: %v", err)
	}
	for _, tc := range persistent {
		if err := hierarchyTestChangeAuth(s, tc.h, []byte("next"), nil); err != nil {
			t.Fatalf("persistent auth for %#x did not survive Reset: %v", uint32(tc.h), err)
		}
	}
}

func TestSetPrimaryPolicyAndPolicyAuthorization(t *testing.T) {
	s := hierarchyTestOpen(t)
	tr := s.Transport()

	// Build the policy digest with a trial session, install it as the owner
	// policy, then authorize HierarchyChangeAuth with a real policy session.
	policy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHOwner, nil)
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, nil,
		hierarchyTestPolicyParams(policy, tpm2.TPMAlgSHA256)); got != 0 {
		t.Fatalf("SetPrimaryPolicy(OWNER): rc=0x%x", uint32(got))
	}
	ps := hierarchyTestStartPolicy(t, s, tpm2.TPMSEPolicy)
	if _, err := (tpm2.PolicySecret{
		AuthHandle: tpm2.TPMRHOwner, PolicySession: ps,
	}).Execute(tr); err != nil {
		t.Fatalf("PolicySecret(OWNER): %v", err)
	}
	change := tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: &hierarchyTestPolicyAuth{handle: ps}},
		NewAuth:    tpm2.TPM2BAuth{Buffer: []byte("policy-pass")},
	}
	if _, err := change.Execute(tr); err != nil {
		t.Fatalf("policy-authorized HierarchyChangeAuth: %v", err)
	}
	hierarchyTestFlush(t, s, ps)
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, nil, []byte("wrong")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("owner auth was not updated by policy command: %v", err)
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, []byte("policy-pass"), []byte("owner-pass")); err != nil {
		t.Fatalf("new owner password rejected: %v", err)
	}

	// Validation failures do not replace the policy.
	badCases := []struct {
		name   string
		params []byte
		want   tpm2.TPMRC
	}{
		{"wrong size", hierarchyTestPolicyParams(make([]byte, 20), tpm2.TPMAlgSHA256), tpm2.TPMRC(tpm2.TPMRCSize | 0x40 | (1 << 8))},
		{"unsupported hash", hierarchyTestPolicyParams(nil, tpm2.TPMAlgID(0x1234)), tpm2.TPMRC(tpm2.TPMRCHash | 0x40 | (2 << 8))},
		{"null with digest", hierarchyTestPolicyParams(make([]byte, 32), tpm2.TPMAlgNull), tpm2.TPMRC(tpm2.TPMRCSize | 0x40 | (1 << 8))},
		{"trailing byte", append(hierarchyTestPolicyParams(nil, tpm2.TPMAlgNull), 0), tpm2.TPMRCSize},
	}
	for _, tc := range badCases {
		got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, []byte("owner-pass"), tc.params)
		if got != tc.want {
			t.Fatalf("SetPrimaryPolicy %s: rc=0x%x, want 0x%x", tc.name, uint32(got), uint32(tc.want))
		}
	}

	// Clear the owner policy: policy authorization becomes unavailable, but
	// password authorization still works.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, []byte("owner-pass"),
		hierarchyTestPolicyParams(nil, tpm2.TPMAlgNull)); got != 0 {
		t.Fatalf("clear owner policy: rc=0x%x", uint32(got))
	}
	ps = hierarchyTestStartPolicy(t, s, tpm2.TPMSEPolicy)
	if _, err := (tpm2.PolicySecret{
		AuthHandle:    tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth([]byte("owner-pass"))},
		PolicySession: ps,
	}).Execute(tr); err != nil {
		t.Fatalf("PolicySecret(OWNER) after clear: %v", err)
	}
	change = tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: &hierarchyTestPolicyAuth{handle: ps}},
		NewAuth:    tpm2.TPM2BAuth{Buffer: []byte("x")},
	}
	if _, err := change.Execute(tr); !errors.Is(err, tpm2.TPMRCAuthUnavailable) {
		t.Fatalf("policy auth after clearing policy: %v, want AUTH_UNAVAILABLE", err)
	}
	hierarchyTestFlush(t, s, ps)
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, []byte("owner-pass"), []byte("final-pass")); err != nil {
		t.Fatalf("password auth after clearing policy: %v", err)
	}

	// Platform policy is reset-scoped.
	platPolicy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHPlatform, nil)
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHPlatform, nil,
		hierarchyTestPolicyParams(platPolicy, tpm2.TPMAlgSHA256)); got != 0 {
		t.Fatalf("SetPrimaryPolicy(PLATFORM): rc=0x%x", uint32(got))
	}
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if ent, ok := s.hierarchyEntity(tpm2.TPMRHPlatform); !ok || ent.policyAvailable {
		t.Fatal("Reset did not clear the platform policy")
	}
}

func TestHierarchyControlSwitchesAndGating(t *testing.T) {
	s := hierarchyTestOpen(t)
	owner := hierarchyTestCreatePrimary(t, s, tpm2.TPMRHOwner, nil)
	endorsement := hierarchyTestCreatePrimary(t, s, tpm2.TPMRHEndorsement, nil)
	platform := hierarchyTestCreatePrimary(t, s, tpm2.TPMRHPlatform, nil)

	// Parameter and authorization validation.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHOwner, nil, []byte{1}); got != tpm2.TPMRC(tpm2.TPMRCValue|(1<<8)) {
		t.Fatalf("ClearControl invalid handle: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHPlatform, nil, []byte{2}); got != tpm2.TPMRC(tpm2.TPMRCValue|0x40|(1<<8)) {
		t.Fatalf("ClearControl invalid disable value: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHLockout, nil, []byte{0}); got != tpm2.TPMRCAuthFail {
		t.Fatalf("lockout enabling clear: rc=0x%x, want AUTH_FAIL", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHLockout, nil,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 0)); got != tpm2.TPMRC(tpm2.TPMRCValue|(1<<8)) {
		t.Fatalf("HierarchyControl invalid auth handle: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, nil,
		hierarchyTestControlParams(tpm2.TPMRHLockout, 0)); got != tpm2.TPMRC(tpm2.TPMRCValue|0x40|(1<<8)) {
		t.Fatalf("HierarchyControl invalid enable: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, nil,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 2)); got != tpm2.TPMRC(tpm2.TPMRCValue|0x40|(2<<8)) {
		t.Fatalf("HierarchyControl invalid state: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatform, 0)); got != tpm2.TPMRCAuthType {
		t.Fatalf("owner disabling platform: rc=0x%x, want AUTH_TYPE", uint32(got))
	}

	// Disabling owner flushes its loaded object and hides its authority.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, nil,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 0)); got != 0 {
		t.Fatalf("disable owner: rc=0x%x", uint32(got))
	}
	if s.startup.hier.enabled(tpm2.TPMRHOwner) {
		t.Fatal("owner hierarchy still enabled")
	}
	if s.startup.objects.lookup(owner.ObjectHandle) != nil {
		t.Fatal("owner loaded object was not flushed when hierarchy disabled")
	}
	if s.startup.objects.lookup(endorsement.ObjectHandle) == nil {
		t.Fatal("endorsement object flushed by owner disable")
	}
	if s.startup.objects.lookup(platform.ObjectHandle) == nil {
		t.Fatal("platform object flushed by owner disable")
	}
	if _, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(s.Transport()); err == nil {
		t.Fatal("CreatePrimary succeeded in disabled owner hierarchy")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, nil,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 1)); got == 0 {
		t.Fatal("owner re-enabled itself while disabled")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 1)); got != 0 {
		t.Fatalf("platform enabling owner: rc=0x%x", uint32(got))
	}
	if !s.startup.hier.enabled(tpm2.TPMRHOwner) {
		t.Fatal("owner hierarchy not re-enabled by platform")
	}

	// Endorsement follows the same disable/re-enable rule.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHEndorsement, nil,
		hierarchyTestControlParams(tpm2.TPMRHEndorsement, 0)); got != 0 {
		t.Fatalf("disable endorsement: rc=0x%x", uint32(got))
	}
	if s.startup.objects.lookup(endorsement.ObjectHandle) != nil {
		t.Fatal("endorsement loaded object was not flushed")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHEndorsement, nil,
		hierarchyTestControlParams(tpm2.TPMRHEndorsement, 1)); got == 0 {
		t.Fatal("endorsement re-enabled itself while disabled")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHEndorsement, 1)); got != 0 {
		t.Fatalf("platform enabling endorsement: rc=0x%x", uint32(got))
	}

	// PlatformNV has its own switch and does not flush platform objects.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatformNV, 0)); got != 0 {
		t.Fatalf("disable platformNV: rc=0x%x", uint32(got))
	}
	if s.startup.hier.enabled(tpm2.TPMRHPlatformNV) {
		t.Fatal("platformNV still enabled")
	}
	if s.startup.objects.lookup(platform.ObjectHandle) == nil {
		t.Fatal("platform object flushed by platformNV disable")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatformNV, 1)); got != 0 {
		t.Fatalf("enable platformNV: rc=0x%x", uint32(got))
	}

	// Disabling platform hides platform authority and flushes its objects;
	// Reset restores every startup switch.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatform, 0)); got != 0 {
		t.Fatalf("disable platform: rc=0x%x", uint32(got))
	}
	if s.startup.hier.enabled(tpm2.TPMRHPlatform) {
		t.Fatal("platform hierarchy still enabled")
	}
	if s.startup.objects.lookup(platform.ObjectHandle) != nil {
		t.Fatal("platform loaded object was not flushed")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatform, 1)); got == 0 {
		t.Fatal("disabled platform re-enabled itself")
	}
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if !s.startup.hier.enabled(tpm2.TPMRHPlatform) || !hierarchyTestStartupZero(s.startup.hier) {
		t.Fatal("Reset did not restore hierarchy startup switches")
	}
}

func TestHierarchyResumePreservesStartup(t *testing.T) {
	s := hierarchyTestOpen(t)
	tr := s.Transport()
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, nil, []byte("owner-secret")); err != nil {
		t.Fatalf("HierarchyChangeAuth(OWNER): %v", err)
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHPlatform, nil, []byte{1}); got != 0 {
		t.Fatalf("disable clear: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil,
		hierarchyTestControlParams(tpm2.TPMRHPlatformNV, 0)); got != 0 {
		t.Fatalf("disable platformNV: rc=0x%x", uint32(got))
	}
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatalf("Shutdown(STATE): %v", err)
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatalf("Startup(STATE): %v", err)
	}
	if !s.device.hier.clearDisabled() || s.startup.hier.enabled(tpm2.TPMRHPlatformNV) {
		t.Fatal("Resume did not preserve persistent clear control and startup switch")
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, []byte("owner-secret"), []byte("owner-next")); err != nil {
		t.Fatalf("owner credential lost across Resume: %v", err)
	}
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if !s.device.hier.clearDisabled() || !s.startup.hier.enabled(tpm2.TPMRHPlatformNV) {
		t.Fatal("Reset did not keep persistent clear control or restore startup switch")
	}
}

func TestHierarchyClearResetsOwnershipOnly(t *testing.T) {
	s := hierarchyTestOpen(t)
	tr := s.Transport()
	platformSecret := []byte("platform-secret")
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, nil, platformSecret); err != nil {
		t.Fatalf("HierarchyChangeAuth(PLATFORM): %v", err)
	}
	platformPolicy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHPlatform, platformSecret)
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHPlatform, platformSecret,
		hierarchyTestPolicyParams(platformPolicy, tpm2.TPMAlgSHA256)); got != 0 {
		t.Fatalf("SetPrimaryPolicy(PLATFORM): rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, platformSecret,
		hierarchyTestControlParams(tpm2.TPMRHPlatformNV, 0)); got != 0 {
		t.Fatalf("disable platformNV: rc=0x%x", uint32(got))
	}
	ownerSecret := []byte("owner-secret")
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, nil, ownerSecret); err != nil {
		t.Fatalf("HierarchyChangeAuth(OWNER): %v", err)
	}
	ownerPolicy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHOwner, ownerSecret)
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, ownerSecret,
		hierarchyTestPolicyParams(ownerPolicy, tpm2.TPMAlgSHA256)); got != 0 {
		t.Fatalf("SetPrimaryPolicy(OWNER): rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, ownerSecret,
		hierarchyTestControlParams(tpm2.TPMRHOwner, 0)); got != 0 {
		t.Fatalf("disable owner: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHEndorsement, nil,
		hierarchyTestControlParams(tpm2.TPMRHEndorsement, 0)); got != 0 {
		t.Fatalf("disable endorsement: rc=0x%x", uint32(got))
	}
	if _, err := (tpm2.Clear{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHPlatform, Auth: tpm2.PasswordAuth(platformSecret)},
	}).Execute(tr); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if !s.startup.hier.enabled(tpm2.TPMRHOwner) || !s.startup.hier.enabled(tpm2.TPMRHEndorsement) ||
		s.startup.hier.enabled(tpm2.TPMRHPlatformNV) {
		t.Fatal("Clear changed the wrong hierarchy switches")
	}
	if ent, ok := s.hierarchyEntity(tpm2.TPMRHOwner); !ok || ent.policyAvailable {
		t.Fatal("Clear did not reset owner policy")
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, ownerSecret, []byte("x")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("old owner auth after Clear: %v, want BAD_AUTH", err)
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, nil, []byte("fresh-owner")); err != nil {
		t.Fatalf("empty owner auth after Clear: %v", err)
	}
	ent, ok := s.hierarchyEntity(tpm2.TPMRHPlatform)
	if !ok || !ent.policyAvailable || !bytes.Equal(ent.policy, platformPolicy) {
		t.Fatal("Clear did not preserve platform policy")
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, platformSecret, []byte("platform-next")); err != nil {
		t.Fatalf("platform credential lost across Clear: %v", err)
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, []byte("platform-next"),
		hierarchyTestControlParams(tpm2.TPMRHPlatformNV, 1)); got != 0 {
		t.Fatalf("enable platformNV after Clear: rc=0x%x", uint32(got))
	}
}

func TestClearControlAndHierarchyPersistence(t *testing.T) {
	profile := DefaultProfile().WithPlatformCommands()
	s, err := openWithProfile(profile, true, 0, WithSeed([]byte("hierarchy-persist")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	ownerSecret := []byte("owner-secret")
	endorsementSecret := []byte("endorsement-secret")
	lockoutSecret := []byte("lockout-secret")
	for _, tc := range []struct {
		h  tpm2.TPMHandle
		to []byte
	}{
		{tpm2.TPMRHOwner, ownerSecret},
		{tpm2.TPMRHEndorsement, endorsementSecret},
		{tpm2.TPMRHLockout, lockoutSecret},
	} {
		if err := hierarchyTestChangeAuth(s, tc.h, nil, tc.to); err != nil {
			_ = s.Close()
			t.Fatalf("HierarchyChangeAuth(%#x): %v", uint32(tc.h), err)
		}
	}
	ownerPolicy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHOwner, ownerSecret)
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, ownerSecret,
		hierarchyTestPolicyParams(ownerPolicy, tpm2.TPMAlgSHA256)); got != 0 {
		_ = s.Close()
		t.Fatalf("SetPrimaryPolicy(OWNER): rc=0x%x", uint32(got))
	}
	endorsementPolicy := make([]byte, 48)
	for i := range endorsementPolicy {
		endorsementPolicy[i] = byte(i + 1)
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHEndorsement, endorsementSecret,
		hierarchyTestPolicyParams(endorsementPolicy, tpm2.TPMAlgSHA384)); got != 0 {
		_ = s.Close()
		t.Fatalf("SetPrimaryPolicy(ENDORSEMENT): rc=0x%x", uint32(got))
	}

	// Clear disabled by platform, then lockout may keep it disabled but not
	// re-enable it. Platform can re-enable it.
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHPlatform, nil, []byte{1}); got != 0 {
		_ = s.Close()
		t.Fatalf("platform disable clear: rc=0x%x", uint32(got))
	}
	if !s.device.hier.clearDisabled() {
		_ = s.Close()
		t.Fatal("clearDisabled false after platform disable")
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCClearControl, tpm2.TPMRHLockout, lockoutSecret, []byte{0}); got != tpm2.TPMRCAuthFail {
		_ = s.Close()
		t.Fatalf("lockout enable clear: rc=0x%x, want AUTH_FAIL", uint32(got))
	}
	if !s.device.hier.clearDisabled() {
		_ = s.Close()
		t.Fatal("failed lockout enable changed clear disable state")
	}
	// Platform auth and policy plus owner disable are reset-scoped.
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHPlatform, nil, []byte("platform-secret")); err != nil {
		_ = s.Close()
		t.Fatalf("platform HierarchyChangeAuth: %v", err)
	}
	platformPolicy := hierarchyTestSecretDigest(t, s, tpm2.TPMRHPlatform, []byte("platform-secret"))
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHPlatform, []byte("platform-secret"),
		hierarchyTestPolicyParams(platformPolicy, tpm2.TPMAlgSHA256)); got != 0 {
		_ = s.Close()
		t.Fatalf("platform SetPrimaryPolicy: rc=0x%x", uint32(got))
	}
	if got := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, []byte("platform-secret"),
		hierarchyTestControlParams(tpm2.TPMRHOwner, 0)); got != 0 {
		_ = s.Close()
		t.Fatalf("disable owner with platform auth: rc=0x%x", uint32(got))
	}
	if err := s.Reset(); err != nil {
		_ = s.Close()
		t.Fatalf("Reset: %v", err)
	}
	if !hierarchyTestStartupZero(s.startup.hier) {
		_ = s.Close()
		t.Fatal("Reset did not clear all startup hierarchy state")
	}
	if err := hierarchyTestChangeAuth(s, tpm2.TPMRHOwner, []byte("wrong"), []byte("x")); !errors.Is(err, tpm2.TPMRCBadAuth) {
		_ = s.Close()
		t.Fatalf("owner secret lost across Reset: %v", err)
	}
	if !s.device.hier.clearDisabled() {
		_ = s.Close()
		t.Fatal("clearDisabled lost across Reset")
	}

	// The observation projection must not contain hierarchy credentials.
	snap, err := s.Snapshot()
	if err != nil {
		_ = s.Close()
		t.Fatalf("Snapshot: %v", err)
	}
	projected, err := json.Marshal(snap)
	if err != nil {
		_ = s.Close()
		t.Fatalf("marshal snapshot: %v", err)
	}
	for _, secret := range [][]byte{ownerSecret, endorsementSecret, lockoutSecret, []byte("platform-secret")} {
		encoded := base64.StdEncoding.EncodeToString(secret)
		if bytes.Contains(projected, secret) || bytes.Contains(projected, []byte(encoded)) {
			_ = s.Close()
			t.Fatal("snapshot projected a hierarchy credential")
		}
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	imageBytes, err := s.State()
	if err != nil {
		t.Fatalf("State after Close: %v", err)
	}

	reopened, err := openWithProfile(profile, false, 0, WithState(imageBytes))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if !reopened.device.hier.clearDisabled() {
		t.Fatal("clearDisabled not restored from image")
	}
	if !hierarchyTestStartupZero(reopened.startup.hier) {
		t.Fatal("startup hierarchy state restored from image")
	}
	if err := hierarchyTestChangeAuth(reopened, tpm2.TPMRHOwner, ownerSecret, []byte("owner-next")); err != nil {
		t.Fatalf("owner auth not restored: %v", err)
	}
	if err := hierarchyTestChangeAuth(reopened, tpm2.TPMRHEndorsement, endorsementSecret, []byte("end-next")); err != nil {
		t.Fatalf("endorsement auth not restored: %v", err)
	}
	if err := hierarchyTestChangeAuth(reopened, tpm2.TPMRHLockout, lockoutSecret, []byte("lockout-next")); err != nil {
		t.Fatalf("lockout auth not restored: %v", err)
	}
	ent, ok := reopened.hierarchyEntity(tpm2.TPMRHOwner)
	if !ok || !ent.policyAvailable || !bytes.Equal(ent.policy, ownerPolicy) {
		t.Fatal("owner policy not restored from image")
	}
	ent, ok = reopened.hierarchyEntity(tpm2.TPMRHEndorsement)
	if !ok || !ent.policyAvailable || !bytes.Equal(ent.policy, endorsementPolicy) {
		t.Fatal("endorsement policy not restored from image")
	}
}

func TestHierarchyInvalidImageRejected(t *testing.T) {
	profile := DefaultProfile().WithPlatformCommands()
	s, err := openWithProfile(profile, false, 0, WithSeed([]byte("hierarchy-bad-image")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	s.device.hier.OwnerAuth = make([]byte, maxDigestSize+1)
	bad, err := s.encodeImage()
	if err != nil {
		_ = s.Close()
		t.Fatalf("encodeImage: %v", err)
	}
	_ = s.Close()
	if _, err := openWithProfile(profile, false, 0, WithState(bad)); !errors.Is(err, ErrState) {
		t.Fatalf("open invalid hierarchy image: %v, want ErrState", err)
	}
}

// StartupClear projects four independent switches. Disable platform last,
// because its authority is needed for the other three transitions.
func TestHierarchySwitchProjections(t *testing.T) {
	s := permanentFlagsOpen(t)
	want := uint32(0xf)
	for _, step := range []struct {
		target tpm2.TPMHandle
		bit    uint32
	}{
		{tpm2.TPMRHOwner, 2},
		{tpm2.TPMRHEndorsement, 4},
		{tpm2.TPMRHPlatformNV, 8},
		{tpm2.TPMRHPlatform, 1},
	} {
		if rc := hierarchyTestRawRC(t, s, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, nil, hierarchyTestControlParams(step.target, 0)); rc != 0 {
			t.Fatalf("disabling %#x: %v", uint32(step.target), rc)
		}
		want &^= step.bit
		if got := readTestTPMProperty(t, s.Transport(), tpm2.TPMPTStartupClear) & 0xf; got != want {
			t.Fatalf("startup switches = %#x, want %#x", got, want)
		}
		snap, err := s.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		state := snap.Startup
		for i, on := range []bool{state.PlatformEnabled, state.OwnerEnabled, state.EndorsementEnabled, state.PlatformNVEnabled} {
			if on != (want&(1<<i) != 0) {
				t.Fatalf("inspection switch %d = %v, want mask %#x", i, on, want)
			}
		}
		permanentFlagsCheck(t, s, "hierarchy disabled", 0)
	}
}
