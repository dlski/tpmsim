package tpmsim

import (
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestDASeparateRecoveryAndPartialIntervals(t *testing.T) {
	s := evictTestOpen(t)
	s.device.applyDictionaryAttackParameters(daParameters{Set: true, MaxTries: 5, RecoveryTime: 2, LockoutRecovery: 9})
	ordinary := &entity{da: true}
	for range 4 {
		_ = s.authFailure(ordinary, 1)
	}
	recovery, ok := s.hierarchyEntity(tpm2.TPMRHLockout)
	if !ok {
		t.Fatal("missing lockout handle")
	}
	_ = s.authFailure(recovery, 1)
	s.device.da.advance(5100, s.device.daConfig.limits(), s.profile.platform)
	if da := s.device.da; da.FailureCount != 2 || da.LockoutCounter != 900 || !da.RecoveryDisabled || da.RecoveryRemaining != 3900 {
		t.Fatalf("partial recovery: %+v", da)
	}
	s.device.da.advance(2900, s.device.daConfig.limits(), s.profile.platform)
	if da := s.device.da; da.FailureCount != 0 || da.LockoutCounter != 0 || !da.RecoveryDisabled {
		t.Fatalf("early release: %+v", da)
	}
	s.device.da.advance(1000, s.device.daConfig.limits(), s.profile.platform)
	if da := s.device.da; da.RecoveryDisabled || da.RecoveryRemaining != 0 {
		t.Fatalf("late release: %+v", da)
	}
}

func TestInspectAuthorityAndSequence(t *testing.T) {
	s := evictTestOpen(t)
	s.startup.hier.DisableOwner = true
	s.device.hier.DisableClear = true
	seq, err := s.addSequence(tpm2.TPMAlgNull, []byte("synthetic event password"))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := s.addSession(tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	ps.Assertions = policyAssertions{AuthValue: true, NVWritten: true, NameHash: make([]byte, 32)}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Startup.OwnerEnabled || !snap.Persistent.ClearDisabled || !snap.Startup.EndorsementEnabled {
		t.Fatal("authority state")
	}
	if len(snap.Startup.Objects) != 1 || len(snap.Startup.Sessions) != 1 {
		t.Fatal("missing inventory")
	}
	o := snap.Startup.Objects[0]
	if o.Handle != uint32(seq.Handle) || o.SequenceAlg != uint16(tpm2.TPMAlgNull) || len(o.Public.Raw) > 0 || len(o.Name) > 0 {
		t.Fatal("sequence reported as key")
	}
	a := snap.Startup.Sessions[0]
	if !a.RequiresAuthValue || !a.ChecksNVWritten || a.NVWritten || !a.HasNameHash || a.Auditing {
		t.Fatal("wrong policy metadata")
	}
}
