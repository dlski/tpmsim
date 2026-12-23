package tpmsim

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

type resumeFailRand struct {
	reads int
}

func (r *resumeFailRand) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("resume test entropy must not be drawn")
}

type resumeFixture struct {
	savedSession tpm2.TPMHandle
	savedSeq     uint64
	objectSeq    uint64
	sessionSeq   uint64
	nvIndex      tpm2.TPMHandle
	pcr0         []byte
	nullSeed     []byte
	pcrCounter   uint32
}

func resumeTestOpen(t *testing.T, platform bool, opts ...Option) *TPM {
	t.Helper()
	p := DefaultProfile()
	if platform {
		p = p.WithPlatformCommands()
	}
	s, err := openWithProfile(p, false, 0, opts...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func resumeTestCall(t *testing.T, s *TPM, cc tpm2.TPMCC, params ...byte) (uint32, []byte) {
	t.Helper()
	cmd := make([]byte, 10+len(params))
	cmd[0], cmd[1] = 0x80, 0x01
	cmd[2] = byte(len(cmd) >> 24)
	cmd[3] = byte(len(cmd) >> 16)
	cmd[4] = byte(len(cmd) >> 8)
	cmd[5] = byte(len(cmd))
	cmd[6] = byte(cc >> 24)
	cmd[7] = byte(cc >> 16)
	cmd[8] = byte(cc >> 8)
	cmd[9] = byte(cc)
	copy(cmd[10:], params)
	rsp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("Send(0x%x) short response: %x", uint32(cc), rsp)
	}
	return uint32(rsp[6])<<24 | uint32(rsp[7])<<16 | uint32(rsp[8])<<8 | uint32(rsp[9]), append([]byte(nil), rsp[10:]...)
}

func resumeTestShutdown(t *testing.T, s *TPM, typ tpm2.TPMSU) {
	t.Helper()
	code, _ := resumeTestCall(t, s, tpm2.TPMCCShutdown, byte(typ>>8), byte(typ))
	if code != 0 {
		t.Fatalf("Shutdown(0x%x): rc=0x%x", uint16(typ), code)
	}
}

// Exercise the transition directly, including preconditions that wire dispatch rejects earlier.
func resumeTestStartup(s *TPM) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advanceClock()
	return s.resume()
}

func resumeTestSession(t *testing.T, s *TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x22}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return r.SessionHandle
}

func resumeSetup(t *testing.T, s *TPM) resumeFixture {
	t.Helper()
	tr := s.Transport()

	for _, pcr := range []int{0, 16, 23} {
		d := bytes.Repeat([]byte{byte(0x10 + pcr)}, 32)
		if _, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.TPMHandle(pcr),
			Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
				{HashAlg: tpm2.TPMAlgSHA256, Digest: d},
			}},
		}).Execute(tr); err != nil {
			t.Fatalf("PCRExtend(%d): %v", pcr, err)
		}
	}

	idx := tpm2.TPMHandle(0x01500301)
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true,
			ReadSTClear: true, WriteSTClear: true, ClearSTClear: true, NoDA: true,
		},
		DataSize: 8,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("resume!!")},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	nrp, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.NVReadLock{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}}).Execute(tr); err != nil {
		t.Fatalf("NV_ReadLock: %v", err)
	}
	nrp, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.NVWriteLock{AuthHandle: tpm2.TPMRHOwner, NVIndex: tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}}).Execute(tr); err != nil {
		t.Fatalf("NV_WriteLock: %v", err)
	}

	obj, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	if _, err := (tpm2.ContextSave{SaveHandle: obj.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("ContextSave(object): %v", err)
	}

	_ = resumeTestSession(t, s, tpm2.TPMSEPolicy)
	saved := resumeTestSession(t, s, tpm2.TPMSEPolicy)
	savedRsp, err := (tpm2.ContextSave{SaveHandle: saved}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextSave(session): %v", err)
	}

	return resumeFixture{
		savedSession: saved,
		savedSeq:     savedRsp.Context.Sequence,
		objectSeq:    s.startup.contexts.objectSeq,
		sessionSeq:   s.startup.contexts.sessionSeq,
		nvIndex:      idx,
		pcr0:         append([]byte(nil), s.startup.pcr.bank(tpm2.TPMAlgSHA256).Values[0]...),
		nullSeed:     append([]byte(nil), s.startup.nullSeed...),
		pcrCounter:   s.startup.pcr.counter,
	}
}

func TestResumeFromShutdownState(t *testing.T) {
	now := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s := resumeTestOpen(t, true,
		WithClock(func() time.Time { return now }),
		WithSeed([]byte("resume-main")),
	)
	f := resumeSetup(t, s)
	ownerSeed := append([]byte(nil), s.device.seeds.Owner...)

	now = now.Add(1500 * time.Millisecond)
	resumeTestShutdown(t, s, tpm2.TPMSUState)

	// Values set after Shutdown must survive Resume except elapsed power-on time
	// and the diagnostic result.
	s.life.safe = false
	s.life.testResult = tpm2.TPMRCFailure
	// The lockout timers advance with elapsed time, not reset on resume.
	s.device.da = daState{FailureCount: 3, LockoutCounter: 5000, LockoutTimer: 5000, InLockout: true}

	rr := &resumeFailRand{}
	oldRand := s.cfg.rand
	s.cfg.rand = rr
	defer func() { s.cfg.rand = oldRand }()

	now = now.Add(500 * time.Millisecond)
	if err := resumeTestStartup(s); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if rr.reads != 0 {
		t.Fatalf("resume drew randomness %d time(s)", rr.reads)
	}

	if s.life.shutdown != shutdownNone || s.life.elapsedMS != 0 || s.life.safe || s.life.testResult != 0 {
		t.Fatalf("lifecycle after resume: shutdown=%v elapsed=%d safe=%v testResult=0x%x",
			s.life.shutdown, s.life.elapsedMS, s.life.safe, uint32(s.life.testResult))
	}
	if s.device.clockMS != 2000 || s.device.resetCount != 0 || s.device.restartCnt != 1 {
		t.Fatalf("clock/counters after resume: clock=%d reset=%d restart=%d",
			s.device.clockMS, s.device.resetCount, s.device.restartCnt)
	}
	if !bytes.Equal(s.startup.nullSeed, f.nullSeed) {
		t.Fatal("resume replaced the null seed")
	}
	if !bytes.Equal(s.device.seeds.Owner, ownerSeed) {
		t.Fatal("resume changed the persistent owner seed")
	}

	sha := s.startup.pcr.bank(tpm2.TPMAlgSHA256)
	if sha == nil || !bytes.Equal(sha.Values[0], f.pcr0) {
		t.Fatal("resume did not restore state-saved PCR 0")
	}
	if !bytes.Equal(sha.Values[16], make([]byte, 32)) ||
		!bytes.Equal(sha.Values[17], bytes.Repeat([]byte{0xff}, 32)) ||
		!bytes.Equal(sha.Values[23], make([]byte, 32)) {
		t.Fatal("resume did not reinitialise non-saved PCRs at locality 0")
	}
	if s.startup.pcr.counter != f.pcrCounter+5 {
		t.Fatalf("PCR counter after resume = %d, want %d", s.startup.pcr.counter, f.pcrCounter+5)
	}
	if s.startup.objects.count() != 0 || s.startup.sessions.count() != 0 {
		t.Fatalf("resume kept loaded state: %d objects, %d sessions",
			s.startup.objects.count(), s.startup.sessions.count())
	}
	saved, ok := s.startup.contexts.saved[f.savedSession]
	if !ok || saved.sequence != f.savedSeq ||
		s.startup.contexts.sessionSeq != f.sessionSeq ||
		s.startup.contexts.objectSeq != f.objectSeq {
		t.Fatal("resume did not preserve saved-context bookkeeping")
	}

	n := s.device.nv.lookup(f.nvIndex)
	if n == nil || !n.Written || !bytes.Equal(n.Data, []byte("resume!!")) ||
		!n.Public.Attributes.Written || !n.Public.Attributes.ReadLocked || !n.Public.Attributes.WriteLocked {
		t.Fatalf("resume changed NV data or locks: %+v", n)
	}
	wantDA := daState{FailureCount: 3, LockoutCounter: 4500, LockoutTimer: 4500, InLockout: true}
	if s.device.da != wantDA {
		t.Fatalf("DA state after resume = %+v, want %+v", s.device.da, wantDA)
	}

	clock, err := (tpm2.ReadClock{}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("ReadClock after resume: %v", err)
	}
	ct := clock.CurrentTime
	if ct.Time != 0 || ct.ClockInfo.Clock != 2000 || ct.ClockInfo.ResetCount != 0 ||
		ct.ClockInfo.RestartCount != 1 || ct.ClockInfo.Safe {
		t.Fatalf("ReadClock after resume = %+v", ct)
	}

	// The marker is consumed once; a second Startup(STATE) is refused atomically.
	if err := resumeTestStartup(s); err == nil || rcOf(err) != rcOf(wire.ParamError(tpm2.TPMRCValue, 1)) {
		t.Fatalf("second resume = %v, want TPM_RC_VALUE parameter 1", err)
	}
	if s.device.restartCnt != 1 || s.startup.pcr.counter != f.pcrCounter+5 {
		t.Fatal("refused second resume changed state")
	}
}

func TestResumePreconditions(t *testing.T) {
	wantWrongMarker := rcOf(wire.ParamError(tpm2.TPMRCValue, 1))

	t.Run("no-shutdown", func(t *testing.T) {
		s := resumeTestOpen(t, true, WithSeed([]byte("resume-no-marker")))
		f := resumeSetup(t, s)
		err := s.resume()
		if err == nil || rcOf(err) != wantWrongMarker {
			t.Fatalf("resume without marker = %v, want TPM_RC_VALUE parameter 1", err)
		}
		if s.life.shutdown != shutdownNone || s.device.restartCnt != 0 || s.device.resetCount != 0 ||
			!bytes.Equal(s.startup.nullSeed, f.nullSeed) ||
			!bytes.Equal(s.startup.pcr.bank(tpm2.TPMAlgSHA256).Values[0], f.pcr0) ||
			s.startup.objects.count() == 0 || s.startup.objects.count() != 1 ||
			s.startup.sessions.count() != 1 {
			t.Fatal("refused resume changed state without marker")
		}
	})

	t.Run("shutdown-clear", func(t *testing.T) {
		s := resumeTestOpen(t, true, WithSeed([]byte("resume-clear-marker")))
		f := resumeSetup(t, s)
		resumeTestShutdown(t, s, tpm2.TPMSUClear)
		err := s.resume()
		if err == nil || rcOf(err) != wantWrongMarker {
			t.Fatalf("resume after Shutdown(CLEAR) = %v, want TPM_RC_VALUE parameter 1", err)
		}
		if s.life.shutdown != shutdownClear || s.device.restartCnt != 0 ||
			!bytes.Equal(s.startup.nullSeed, f.nullSeed) ||
			s.startup.objects.count() != 1 || s.startup.sessions.count() != 1 {
			t.Fatal("refused resume after Shutdown(CLEAR) changed state")
		}
	})

	t.Run("default-profile", func(t *testing.T) {
		s := resumeTestOpen(t, false, WithSeed([]byte("resume-default")))
		if _, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.TPMHandle(0),
			Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
				{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{0x41}, 32)},
			}},
		}).Execute(s.Transport()); err != nil {
			t.Fatalf("PCRExtend: %v", err)
		}
		resumeTestShutdown(t, s, tpm2.TPMSUState)
		beforeNull := append([]byte(nil), s.startup.nullSeed...)
		beforePCR := append([]byte(nil), s.startup.pcr.bank(tpm2.TPMAlgSHA256).Values[0]...)
		beforeCounter := s.startup.pcr.counter
		err := s.resume()
		if err == nil || rcOf(err) != tpm2.TPMRCValue {
			t.Fatalf("resume on default profile = %v, want TPM_RC_VALUE", err)
		}
		if s.life.shutdown != shutdownState || s.device.restartCnt != 0 ||
			!bytes.Equal(s.startup.nullSeed, beforeNull) ||
			!bytes.Equal(s.startup.pcr.bank(tpm2.TPMAlgSHA256).Values[0], beforePCR) ||
			s.startup.pcr.counter != beforeCounter {
			t.Fatal("refused default-profile resume changed state")
		}
	})

	t.Run("closed", func(t *testing.T) {
		s := resumeTestOpen(t, true, WithSeed([]byte("resume-closed")))
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := s.resume(); !errors.Is(err, ErrClosed) {
			t.Fatalf("resume after Close = %v, want ErrClosed", err)
		}
	})
}

func TestResumeVersusResetAndRestart(t *testing.T) {
	now := time.Date(2036, 5, 6, 7, 8, 9, 0, time.UTC)
	clock := func() time.Time { return now }
	open := func() (*TPM, resumeFixture) {
		s := resumeTestOpen(t, true,
			WithClock(clock),
			WithSeed([]byte("resume-compare")),
		)
		return s, resumeSetup(t, s)
	}

	resumed, rf := open()
	resumeTestShutdown(t, resumed, tpm2.TPMSUState)
	if err := resumeTestStartup(resumed); err != nil {
		t.Fatalf("resume: %v", err)
	}

	reset, resetFixture := open()
	if err := reset.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	restarted, restartFixture := open()
	if err := restarted.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}

	sha := resumed.startup.pcr.bank(tpm2.TPMAlgSHA256)
	if !bytes.Equal(sha.Values[0], rf.pcr0) || !bytes.Equal(sha.Values[16], make([]byte, 32)) ||
		resumed.startup.pcr.counter != rf.pcrCounter+5 ||
		!bytes.Equal(resumed.startup.nullSeed, rf.nullSeed) ||
		resumed.device.resetCount != 0 || resumed.device.restartCnt != 1 {
		t.Fatal("resume did not retain PCR 0/null seed and rebuild PCR 16")
	}
	if n := resumed.device.nv.lookup(rf.nvIndex); n == nil || !n.Written || !n.Public.Attributes.ReadLocked || !n.Public.Attributes.WriteLocked {
		t.Fatal("resume lost NV data or ClearSTClear/lock state")
	}
	if len(resumed.startup.contexts.saved) != 1 {
		t.Fatal("resume lost saved-context reservations")
	}
	if resumed.startup.objects.count() != 0 || resumed.startup.sessions.count() != 0 {
		t.Fatal("resume kept loaded objects or sessions")
	}

	for _, tc := range []struct {
		name      string
		s         *TPM
		reset     uint32
		restart   uint32
		before    resumeFixture
		nvWritten bool
		saved     int
	}{
		{"reset", reset, 1, 0, resetFixture, false, 0},
		{"restart", restarted, 0, 1, restartFixture, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.s.startup.pcr.bank(tpm2.TPMAlgSHA256)
			if tc.s.device.resetCount != tc.reset || tc.s.device.restartCnt != tc.restart {
				t.Fatalf("counters reset=%d restart=%d, want %d/%d",
					tc.s.device.resetCount, tc.s.device.restartCnt, tc.reset, tc.restart)
			}
			if bytes.Equal(tc.s.startup.nullSeed, tc.before.nullSeed) != (tc.restart != 0) {
				t.Fatal("only restart should keep its own null seed")
			}
			want := uint32(pcrStartupCounter)
			if tc.restart != 0 {
				want += tc.before.pcrCounter
			}
			if !bytes.Equal(b.Values[0], make([]byte, 32)) || tc.s.startup.pcr.counter != want {
				t.Fatal("wrong PCR contents or generation after clear start")
			}
			n := tc.s.device.nv.lookup(rf.nvIndex)
			if n == nil || n.Written != tc.nvWritten || !bytes.Equal(n.Data, make([]byte, 8)) ||
				n.Public.Attributes.ReadLocked || n.Public.Attributes.WriteLocked {
				t.Fatalf("clear start did not clear NV contents/locks: %+v", n)
			}
			if len(tc.s.startup.contexts.saved) != tc.saved ||
				tc.s.startup.objects.count() != 0 || tc.s.startup.sessions.count() != 0 {
				t.Fatal("unexpected loaded or saved state after clear start")
			}
		})
	}
}
