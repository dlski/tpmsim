package tpmsim

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func daParametersOpen(t *testing.T, platform bool, now *time.Time, opts ...Option) *TPM {
	t.Helper()
	profile := DefaultProfile()
	if platform {
		profile = profile.WithPlatformCommands()
	}
	all := []Option{WithSeed([]byte("da-parameters-test"))}
	if now != nil {
		all = append(all, WithClock(func() time.Time { return *now }))
	}
	all = append(all, opts...)
	s, err := openWithProfile(profile, false, 0, all...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func daParametersRawParams(maxTries, recovery, lockoutRecovery uint32) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out[0:4], maxTries)
	binary.BigEndian.PutUint32(out[4:8], recovery)
	binary.BigEndian.PutUint32(out[8:12], lockoutRecovery)
	return out
}

func daParametersFrame(handle tpm2.TPMHandle, auth, params []byte) []byte {
	area := make([]byte, 0, 9+len(auth))
	area = binary.BigEndian.AppendUint32(area, uint32(tpm2.TPMRSPW))
	area = binary.BigEndian.AppendUint16(area, 0)
	area = append(area, 0)
	area = binary.BigEndian.AppendUint16(area, uint16(len(auth)))
	area = append(area, auth...)

	body := binary.BigEndian.AppendUint32(nil, uint32(handle))
	body = binary.BigEndian.AppendUint32(body, uint32(len(area)))
	body = append(body, area...)
	body = append(body, params...)

	out := make([]byte, 10, 10+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(out[2:6], uint32(10+len(body)))
	binary.BigEndian.PutUint32(out[6:10], uint32(tpm2.TPMCCDictionaryAttackParameters))
	return append(out, body...)
}

func daParametersNoSessionFrame(params []byte) []byte {
	out := make([]byte, 10, 10+len(params))
	binary.BigEndian.PutUint16(out[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(out[2:6], uint32(10+len(params)))
	binary.BigEndian.PutUint32(out[6:10], uint32(tpm2.TPMCCDictionaryAttackParameters))
	return append(out, params...)
}

func daParametersCall(t *testing.T, s *TPM, frame []byte) uint32 {
	t.Helper()
	out, err := s.Transport().Send(frame)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("response too short: %x", out)
	}
	return binary.BigEndian.Uint32(out[6:10])
}

func daParametersSet(t *testing.T, s *TPM, auth []byte, maxTries, recovery, lockoutRecovery uint32) uint32 {
	t.Helper()
	return daParametersCall(t, s, daParametersFrame(
		tpm2.TPMRHLockout, auth, daParametersRawParams(maxTries, recovery, lockoutRecovery)))
}

func daParametersLimits(s *TPM) (int, uint64, uint64) {
	l := s.device.daConfig.limits()
	return l.tries, l.intervalMS, l.recoveryMS
}

func daParametersProperty(t *testing.T, s *TPM, id uint32) uint32 {
	t.Helper()
	for _, p := range s.tpmProperties() {
		if p.ID == id {
			return p.Value
		}
	}
	t.Fatalf("property 0x%x not reported", id)
	return 0
}

func daParametersWantProps(t *testing.T, s *TPM, tries, interval, recovery uint32) {
	t.Helper()
	if got := daParametersProperty(t, s, uint32(tpm2.TPMPTMaxAuthFail)); got != tries {
		t.Fatalf("TPM_PT_MAX_AUTH_FAIL = %d, want %d", got, tries)
	}
	if got := daParametersProperty(t, s, uint32(tpm2.TPMPTLockoutInterval)); got != interval {
		t.Fatalf("TPM_PT_LOCKOUT_INTERVAL = %d, want %d", got, interval)
	}
	if got := daParametersProperty(t, s, uint32(tpm2.TPMPTLockoutRecovery)); got != recovery {
		t.Fatalf("TPM_PT_LOCKOUT_RECOVERY = %d, want %d", got, recovery)
	}
}

func TestDAParametersDefaults(t *testing.T) {
	zero := &TPM{}
	tries, interval, recovery := daParametersLimits(zero)
	if tries != 3 || interval != 1_000_000 || recovery != 1_000_000 {
		t.Fatalf("default daLimits = (%d, %dms, %dms), want (3, 1000000ms, 1000000ms)",
			tries, interval, recovery)
	}

	s := daParametersOpen(t, true, nil)
	tries, interval, recovery = daParametersLimits(s)
	if tries != maxAuthFail || interval != lockoutIntervalMS || recovery != lockoutRecoveryMS {
		t.Fatalf("open daLimits = (%d, %dms, %dms)", tries, interval, recovery)
	}
	daParametersWantProps(t, s, 3, 1000, 1000)
}

func TestDAParametersCustomThresholdAndFakeTime(t *testing.T) {
	now := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s := daParametersOpen(t, true, &now)

	if rc := daParametersSet(t, s, nil, 2, 5, 7); rc != 0 {
		t.Fatalf("DictionaryAttackParameters rc=0x%x", rc)
	}
	if tries, interval, recovery := daParametersLimits(s); tries != 2 || interval != 5000 || recovery != 7000 {
		t.Fatalf("custom daLimits = (%d, %dms, %dms), want (2, 5000ms, 7000ms)",
			tries, interval, recovery)
	}
	daParametersWantProps(t, s, 2, 5, 7)

	ent := &entity{da: true}
	wantAuthFail := rcOf(wire.SessionError(tpm2.TPMRCAuthFail, 1))
	if err := s.authFailure(ent, 1); rcOf(err) != wantAuthFail {
		t.Fatalf("first failure rc=0x%x, want 0x%x", uint32(rcOf(err)), uint32(wantAuthFail))
	}
	if s.device.da.FailureCount != 1 || s.device.da.InLockout || s.device.da.LockoutCounter != 5000 {
		t.Fatalf("after first failure DA = %+v", s.device.da)
	}

	// Fake time advances the interval countdown through a normal command.
	now = now.Add(2 * time.Second)
	if _, err := (tpm2.ReadClock{}).Execute(s.Transport()); err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	if s.device.da.LockoutCounter != 3000 {
		t.Fatalf("after 2s LockoutCounter = %d, want 3000", s.device.da.LockoutCounter)
	}

	// The custom threshold locks after the second failure with the custom timer.
	if err := s.authFailure(ent, 1); rcOf(err) != wantAuthFail {
		t.Fatalf("second failure rc=0x%x, want 0x%x", uint32(rcOf(err)), uint32(wantAuthFail))
	}
	if !s.device.da.InLockout || s.device.da.LockoutTimer != 5000 || s.device.da.FailureCount != 2 {
		t.Fatalf("after second failure DA = %+v", s.device.da)
	}
	if err := s.checkAuthValue(&cmdCtx{}, 0, tpm2.TPMRHLockout, ent); rcOf(err) != tpm2.TPMRCLockout {
		t.Fatalf("locked entity: %v, want TPM_RC_LOCKOUT", err)
	}

	daParametersWantProps(t, s, 2, 5, 7)
	if got := daParametersProperty(t, s, uint32(tpm2.TPMPTLockoutCounter)); got != 2 {
		t.Fatalf("locked failure counter %d, want 2", got)
	}
	now = now.Add(5 * time.Second)
	if _, err := (tpm2.ReadClock{}).Execute(s.Transport()); err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	if s.device.da.InLockout || s.device.da.LockoutTimer != 0 || s.device.da.FailureCount != 1 {
		t.Fatalf("after lockout recovery DA = %+v", s.device.da)
	}
	if err := s.checkAuthValue(&cmdCtx{}, 0, tpm2.TPMRHLockout, ent); err != nil {
		t.Fatalf("unlocked entity still refused: %v", err)
	}
}

func TestDAParametersActiveTimers(t *testing.T) {
	now := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s := daParametersOpen(t, true, &now)
	ent := &entity{da: true}

	// A change to lockoutRecovery only affects lockoutAuth. Shortening
	// recoveryTime counts the 50 seconds already spent in lockout.
	if rc := daParametersSet(t, s, nil, 1, 200, 100); rc != 0 {
		t.Fatal(rc)
	}
	s.authFailure(ent, 1)
	now = now.Add(50 * time.Second)
	if rc := daParametersSet(t, s, nil, 1, 200, 10); rc != 0 {
		t.Fatal(rc)
	}
	if da := s.device.da; !da.InLockout || da.LockoutTimer != 150000 || da.FailureCount != 1 {
		t.Fatalf("lockoutAuth interval changed ordinary recovery: %+v", da)
	}
	if rc := daParametersSet(t, s, nil, 1, 100, 10); rc != 0 {
		t.Fatal(rc)
	}
	if da := s.device.da; !da.InLockout || da.LockoutTimer != 50000 {
		t.Fatalf("new interval: %+v", da)
	}
	if rc := daParametersSet(t, s, nil, 1, 30, 10); rc != 0 {
		t.Fatal(rc)
	}
	if da := s.device.da; da.InLockout || da.FailureCount != 0 || da.LockoutTimer != 0 {
		t.Fatalf("elapsed interval: %+v", da)
	}

	// Rebase the ordinary failure interval as well: 30s elapsed of 100s with
	// a new 50s interval leaves 20s and preserves the recorded failure.
	s.device.da = daState{}
	if rc := daParametersSet(t, s, nil, 5, 100, 100); rc != 0 {
		t.Fatalf("set interval parameters rc=0x%x", rc)
	}
	s.authFailure(ent, 1)
	now = now.Add(30 * time.Second)
	if _, err := (tpm2.ReadClock{}).Execute(s.Transport()); err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	if rc := daParametersSet(t, s, nil, 5, 50, 100); rc != 0 {
		t.Fatalf("shorten failure interval rc=0x%x", rc)
	}
	if s.device.da.FailureCount != 1 || s.device.da.LockoutCounter != 20_000 {
		t.Fatalf("rebased interval DA = %+v, want FailureCount 1 and LockoutCounter 20000", s.device.da)
	}

	// Lowering maxTries to the recorded failures enters lockout immediately.
	s.device.da = daState{}
	if rc := daParametersSet(t, s, nil, 4, 100, 100); rc != 0 {
		t.Fatalf("set threshold parameters rc=0x%x", rc)
	}
	s.authFailure(ent, 1)
	s.authFailure(ent, 1)
	if s.device.da.FailureCount != 2 || s.device.da.InLockout {
		t.Fatalf("two failures DA = %+v", s.device.da)
	}
	if rc := daParametersSet(t, s, nil, 2, 100, 30); rc != 0 {
		t.Fatalf("lower maxTries rc=0x%x", rc)
	}
	if !s.device.da.InLockout || s.device.da.LockoutTimer != 100_000 || s.device.da.FailureCount != 2 {
		t.Fatalf("lowered-threshold lockout DA = %+v", s.device.da)
	}
}

func TestDAParametersExplicitZeroRestartAndPersistence(t *testing.T) {
	now := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	profile := DefaultProfile().WithPlatformCommands()
	s := daParametersOpen(t, true, &now)

	// Explicit zeroes are configuration, not the zero value that selects defaults.
	if rc := daParametersSet(t, s, nil, 0, 0, 0); rc != 0 {
		t.Fatalf("set explicit zeroes rc=0x%x", rc)
	}
	if !s.device.daConfig.Set {
		t.Fatal("explicit zero parameters were not marked set")
	}
	if tries, interval, recovery := daParametersLimits(s); tries != 0 || interval != 0 || recovery != 0 {
		t.Fatalf("explicit zero daLimits = (%d, %dms, %dms)", tries, interval, recovery)
	}
	daParametersWantProps(t, s, 0, 0, 0)
	if rc := hierarchyTestRawRC(t, s, tpm2.TPMCCDictionaryAttackLockReset, tpm2.TPMRHLockout, nil, nil); rc != 0 {
		t.Fatal(rc)
	}
	if !s.device.da.InLockout {
		t.Fatal("zero threshold permits protected use after reset")
	}

	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !s.device.daConfig.Set {
		t.Fatal("Restart lost the explicit zero flag")
	}
	if tries, interval, recovery := daParametersLimits(s); tries != 0 || interval != 0 || recovery != 0 {
		t.Fatalf("after Restart daLimits = (%d, %dms, %dms)", tries, interval, recovery)
	}

	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	restored, err := openWithProfile(profile, false, 0, WithState(img))
	if err != nil {
		t.Fatalf("open restored explicit zeroes: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	if restored.device.daConfig != (daParameters{Set: true}) {
		t.Fatalf("restored explicit zero config = %+v", restored.device.daConfig)
	}
	if tries, interval, recovery := daParametersLimits(restored); tries != 0 || interval != 0 || recovery != 0 {
		t.Fatalf("restored explicit zero daLimits = (%d, %dms, %dms)", tries, interval, recovery)
	}

	// Nonzero custom parameters survive Restart, Reset and a state image.
	if rc := daParametersSet(t, s, nil, 4, 11, 13); rc != 0 {
		t.Fatalf("set custom parameters rc=0x%x", rc)
	}
	checkCustom := func(t *testing.T, what string, dev *TPM) {
		t.Helper()
		if tries, interval, recovery := daParametersLimits(dev); tries != 4 || interval != 11_000 || recovery != 13_000 {
			t.Fatalf("%s daLimits = (%d, %dms, %dms)", what, tries, interval, recovery)
		}
		daParametersWantProps(t, dev, 4, 11, 13)
	}
	checkCustom(t, "set", s)
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	checkCustom(t, "after Restart", s)
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	checkCustom(t, "after Reset", s)
	img, err = s.State()
	if err != nil {
		t.Fatalf("State custom: %v", err)
	}
	restoredCustom, err := openWithProfile(profile, false, 0, WithState(img))
	if err != nil {
		t.Fatalf("open restored custom: %v", err)
	}
	t.Cleanup(func() { _ = restoredCustom.Close() })
	checkCustom(t, "after state reopen", restoredCustom)
}

func TestDAParametersRefusals(t *testing.T) {
	params := daParametersRawParams(2, 5, 7)

	off := daParametersOpen(t, false, nil)
	if rc := daParametersCall(t, off, daParametersFrame(tpm2.TPMRHLockout, nil, params)); rc != uint32(tpm2.TPMRCCommandCode) {
		t.Fatalf("non-platform profile rc=0x%x, want TPM_RC_COMMAND_CODE", rc)
	}

	s := daParametersOpen(t, true, nil)
	wantWrongHandle := uint32(rcOf(wire.HandleError(tpm2.TPMRCValue, 1)))
	wantShort := uint32(rcOf(wire.ParamError(tpm2.TPMRCInsufficient, 1)))

	if rc := daParametersCall(t, s, daParametersNoSessionFrame(params)); rc != uint32(tpm2.TPMRCAuthMissing) {
		t.Fatalf("missing authorization rc=0x%x, want TPM_RC_AUTH_MISSING", rc)
	}
	if rc := daParametersCall(t, s, daParametersFrame(tpm2.TPMRHOwner, nil, params)); rc != wantWrongHandle {
		t.Fatalf("wrong handle rc=0x%x, want 0x%x", rc, wantWrongHandle)
	}
	if rc := daParametersCall(t, s, daParametersFrame(tpm2.TPMRHLockout, nil, params[:11])); rc != wantShort {
		t.Fatalf("short parameters rc=0x%x, want 0x%x", rc, wantShort)
	}
	if rc := daParametersCall(t, s, daParametersFrame(tpm2.TPMRHLockout, nil, append(append([]byte(nil), params...), 0))); rc != uint32(tpm2.TPMRCSize) {
		t.Fatalf("trailing parameter rc=0x%x, want TPM_RC_SIZE", rc)
	}

	s.device.hier.LockoutAuth = []byte("secret")
	wantBadAuth := uint32(rcOf(wire.SessionError(tpm2.TPMRCAuthFail, 1)))
	if rc := daParametersSet(t, s, []byte("wrong"), 2, 5, 7); rc != wantBadAuth {
		t.Fatalf("wrong lockoutAuth rc=0x%x, want 0x%x", rc, wantBadAuth)
	}

	// A failed lockout password disables this credential alone.
	if s.device.daConfig != (daParameters{}) {
		t.Fatalf("refusals changed daConfig to %+v", s.device.daConfig)
	}
	if s.device.da != (daState{RecoveryDisabled: true, RecoveryRemaining: lockoutRecoveryMS}) {
		t.Fatalf("refusals changed DA state to %+v", s.device.da)
	}
	daParametersWantProps(t, s, 3, 1000, 1000)
	s.device.da.advance(lockoutRecoveryMS, s.device.daConfig.limits(), s.profile.platform)
	if rc := daParametersSet(t, s, []byte("secret"), 2, 5, 7); rc != 0 {
		t.Fatalf("authorized call rc=0x%x", rc)
	}
	if tries, interval, recovery := daParametersLimits(s); tries != 2 || interval != 5000 || recovery != 7000 {
		t.Fatalf("authorized daLimits = (%d, %dms, %dms)", tries, interval, recovery)
	}
}

// An older image advertised lockout while storing zero failedTries. Opening
// it must preserve lockout and the remaining time until the next decrement.
func TestDALockedImageRecovery(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s := daParametersOpen(t, true, &now)
	if rc := daParametersSet(t, s, nil, 2, 5, 9); rc != 0 {
		t.Fatal(rc)
	}
	s.device.da = daState{InLockout: true, LockoutCounter: 3000, LockoutTimer: 7000}
	// Reopen the legacy image, then the image saved after migration.
	for range 2 {
		img, err := s.State()
		if err != nil {
			t.Fatal(err)
		}
		s = daParametersOpen(t, true, &now, WithState(img))
		if da := s.device.da; !da.InLockout || da.FailureCount != 2 || da.LockoutTimer != 3000 {
			t.Fatalf("restored lockout %+v", da)
		}
	}
	s.device.da.advance(2999, s.device.daConfig.limits(), s.profile.platform)
	if !s.device.da.InLockout {
		t.Fatal("released lockout before interval elapsed")
	}
	s.device.da.advance(1, s.device.daConfig.limits(), s.profile.platform)
	if da := s.device.da; da.InLockout || da.FailureCount != 1 || da.LockoutCounter != 5000 {
		t.Fatalf("first recovery %+v", da)
	}
}

func TestDAThresholdChangesKeepFailures(t *testing.T) {
	s := daParametersOpen(t, true, nil)
	s.device.applyDictionaryAttackParameters(daParameters{Set: true, MaxTries: 4, RecoveryTime: 5, LockoutRecovery: 11})
	for range 3 {
		s.authFailure(&entity{da: true}, 1)
	}
	s.device.da.advance(1000, s.device.daConfig.limits(), s.profile.platform)
	s.device.applyDictionaryAttackParameters(daParameters{Set: true, MaxTries: 2, RecoveryTime: 5, LockoutRecovery: 11})
	if da := s.device.da; !da.InLockout || da.FailureCount != 3 || da.LockoutTimer != 9000 {
		t.Fatalf("lower threshold %+v", da)
	}
	s.device.da.advance(4000, s.device.daConfig.limits(), s.profile.platform)
	if da := s.device.da; !da.InLockout || da.FailureCount != 2 || da.LockoutTimer != 5000 {
		t.Fatalf("still locked %+v", da)
	}
	s.device.applyDictionaryAttackParameters(daParameters{Set: true, MaxTries: 3, RecoveryTime: 5, LockoutRecovery: 11})
	if da := s.device.da; da.InLockout || da.FailureCount != 2 {
		t.Fatalf("raised threshold %+v", da)
	}
}
