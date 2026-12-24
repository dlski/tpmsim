package tpmsim

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
)

func TestCommandSessionAndFaultRules(t *testing.T) {
	for cc, spec := range commands {
		// Derive expectations from the Part 3 groups only in this test.
		nv := strings.HasPrefix(spec.name, "TPM2_NV_")
		for _, kind := range []string{FaultNVRate, FaultNVUnavailable} {
			in := faultInput{req: Request{Command: cc}}
			if faultApplies(kind, in) != nv || nv && spec.nvIndex == nil && cc != tpm2.TPMCCNVGlobalWriteLock {
				t.Errorf("%s: wrong %s eligibility or missing NV index", spec.name, kind)
			}
			in.unsupported = true
			if faultApplies(kind, in) {
				t.Errorf("disabled %s consumed %s", spec.name, kind)
			}
		}
		noSessions := cc == tpm2.TPMCCStartup || cc == tpm2.TPMCCContextLoad || cc == tpm2.TPMCCContextSave || cc == tpm2.TPMCCFlushContext
		if spec.noSessions != noSessions || noSessions && (spec.protection != 0 || len(spec.auth) != 0) {
			t.Errorf("%s: inconsistent session admission", spec.name)
		}
		slot := 0
		switch cc {
		case tpm2.TPMCCGetSessionAuditDigest, tpm2.TPMCCPolicyNV, tpm2.TPMCCPolicyAuthorizeNV:
			slot = 3
		case tpm2.TPMCCPolicySecret, tpm2.TPMCCPolicySigned:
			slot = 2
		default:
			if strings.HasPrefix(spec.name, "TPM2_Policy") || cc == tpm2.TPMCCContextSave {
				slot = 1
			}
		}
		if spec.sessionHandle != slot || slot > spec.handles {
			t.Errorf("%s: session handle is H%d, want H%d", spec.name, spec.sessionHandle, slot)
		}
		role := roleUSER
		switch cc {
		case tpm2.TPMCCActivateCredential, tpm2.TPMCCCertify, tpm2.TPMCCObjectChangeAuth, tpm2.TPMCCNVChangeAuth, tpm2.TPMCCNVUndefineSpaceSpecial:
			role = roleADMIN
		case tpm2.TPMCCDuplicate:
			role = roleDUP
		}
		if spec.role(0) != role || spec.role(1) != roleUSER || role != roleUSER && len(spec.auth) == 0 {
			t.Errorf("%s: incorrect authorization roles", spec.name)
		}
	}
}

func TestHostStartAccountsForIdleTimeOnce(t *testing.T) {
	now := time.Unix(1800000000, 0)
	d, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).With(
		WithClock(func() time.Time { return now }), WithSeed([]byte("previous epoch")),
	).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.device.da.RecoveryDisabled = true
	d.device.da.RecoveryRemaining = 12000
	now = now.Add(8 * time.Second)
	original := d.cfg.rand
	d.cfg.rand = bytes.NewReader(nil)
	if d.Reset() == nil {
		t.Fatal("expected null seed draw to fail")
	}
	if d.device.da.RecoveryRemaining != 12000 || d.device.clockMS != 0 || d.life.lastRun.Equal(now) {
		t.Fatal("failed start consumed old interval")
	}
	d.cfg.rand = original
	if err := d.Reset(); err != nil {
		t.Fatal(err)
	}
	if d.device.da.RecoveryRemaining != 4000 || d.device.clockMS != 8000 || d.life.elapsedMS != 0 || d.startup.sessionMS != 0 {
		t.Fatalf("recovery=%d Clock=%d Time=%d policy=%d", d.device.da.RecoveryRemaining, d.device.clockMS, d.life.elapsedMS, d.startup.sessionMS)
	}
	if err := d.Restart(); err != nil {
		t.Fatal(err)
	}
	if d.device.da.RecoveryRemaining != 4000 || d.device.clockMS != 8000 {
		t.Fatal("idle interval charged twice")
	}
}

func TestAuxiliaryParameterDirections(t *testing.T) {
	for _, tc := range []struct {
		cc   tpm2.TPMCC
		dirs uint8
	}{
		{tpm2.TPMCCGetTestResult, encryptParam},
		{tpm2.TPMCCStartAuthSession, decryptParam | encryptParam},
		{tpm2.TPMCCPolicySecret, decryptParam | encryptParam},
		{tpm2.TPMCCPolicyPCR, decryptParam},
		{tpm2.TPMCCPolicyGetDigest, encryptParam},
	} {
		spec := commands[tc.cc]
		if spec.protection != tc.dirs {
			t.Errorf("%s directions=%#x want %#x", spec.name, spec.protection, tc.dirs)
		}
	}
	// A real HMAC session cannot request output protection on PolicyPCR.
	d, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	session, err := d.addSession(tpm2.TPMSEHMAC, tpm2.TPMAlgSHA256, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	session.AESBits = 128
	c := &cmdCtx{cc: tpm2.TPMCCPolicyPCR, spec: commands[tpm2.TPMCCPolicyPCR], sessions: []authSession{{handle: session.Handle, attrs: encryptParam}}}
	if err := d.checkSessionLayout(c); err == nil || rcOf(err) != tpm2.TPMRCAttributes|0x900 {
		t.Fatalf("PolicyPCR output protection: %v", err)
	}
}

func TestPolicySessionHandlePositions(t *testing.T) {
	slots := newSessionSlots()
	trial := &session{Type: tpm2.TPMSETrial, Handle: 0x03000000}
	hmac := &session{Type: tpm2.TPMSEHMAC, Handle: 0x02000000}
	slots.install(trial.Handle, trial)
	slots.install(hmac.Handle, hmac)
	for i, cc := range []tpm2.TPMCC{tpm2.TPMCCPolicyPCR, tpm2.TPMCCPolicySecret, tpm2.TPMCCPolicyNV} {
		c := cmdCtx{spec: commands[cc], handles: make([]tpm2.TPMHandle, i+1)}
		c.handles[i] = trial.Handle
		if got, err := c.policySession(&slots); err != nil || got != trial {
			t.Fatalf("%s: trial session at H%d: %v", c.spec.name, i+1, err)
		}
		c.handles[i] = hmac.Handle
		want := tpm2.TPMRCHandle | tpm2.TPMRC((i+1)<<8)
		if _, err := c.policySession(&slots); rcOf(err) != want {
			t.Errorf("%s: HMAC session returned %#x, want %#x", c.spec.name, rcOf(err), want)
		}
	}
}
