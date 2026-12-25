package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/dlski/tpmsim/tpmsim/tpmsimtest"
	"github.com/google/go-tpm/tpm2"
)

func TestPCRGroupLifetime(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)
	d := openBasicProfile(t, profile)
	tr := d.Transport()
	secret := []byte("group password")
	set := func() {
		t.Helper()
		if err := policy.SetPCRAuthValue(tr, 16, nil, append(bytes.Clone(secret), 0)); err != nil {
			t.Fatal(err)
		}
	}
	reset := func(auth tpm2.Session, want uint32) {
		t.Helper()
		_, err := (tpm2.PCRReset{PCRHandle: tpm2.AuthHandle{Handle: 23, Auth: auth}}).Execute(tr)
		wantPolicyRC(t, "PCR_Reset", err, want)
	}
	set()
	reset(tpm2.PasswordAuth(nil), 0x9a2)
	reset(tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(secret)), 0)
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	reset(tpm2.PasswordAuth(nil), 0x9a2)
	reset(tpm2.PasswordAuth(secret), 0)
	if err := d.Restart(); err != nil {
		t.Fatal(err)
	}
	reset(tpm2.PasswordAuth(nil), 0)
	set()
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	reset(tpm2.PasswordAuth(nil), 0)
	set()
	if err := d.Reset(); err != nil {
		t.Fatal(err)
	}
	reset(tpm2.PasswordAuth(nil), 0)
}

func TestPCRGroupResponseCredential(t *testing.T) {
	tr := openBasicProfile(t, tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)).Transport()
	current, next := []byte("first"), []byte("later")
	if err := policy.SetPCRAuthValue(tr, 16, nil, current); err != nil {
		t.Fatal(err)
	}
	session, closeSession, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, tpm2.Auth(current))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()
	if err := policy.SetPCRAuthValue(tr, 23, changedCredential{session, current, next}, next); err != nil {
		t.Fatalf("authenticated response: %v", err)
	}
	if err := policy.SetPCRAuthValue(tr, 16, tpm2.PasswordAuth(next), nil); err != nil {
		t.Fatalf("credential on other group member: %v", err)
	}
}

func TestPCRPolicyImage(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPCRAuthGroup(23)
	d := extensionDevice(t, profile)
	tr := d.Transport()
	secret := []byte("test-only PCR password")
	if err := policy.SetPCRAuthValue(tr, 23, nil, secret); err != nil {
		t.Fatal(err)
	}
	digest := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyCommandCode, probeU32(uint32(tpm2.TPMCCPCRReset)))
	if err := policy.SetPCRAuthPolicy(tr, nil, 23, tpm2.TPMAlgSHA256, digest); err != nil {
		t.Fatal(err)
	}
	snap, page, err := d.Capture(20)
	if err != nil || !bytes.Equal(snap.Persistent.PCRPolicy, digest) || snap.Instance.Profile.PCRAuthMask != 1<<23 {
		t.Fatalf("PCR policy projection: %v", err)
	}
	encoded, err := json.Marshal([]any{snap, page})
	if err != nil || bytes.Contains(encoded, secret) || bytes.Contains(encoded, []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Fatal("PCR credential exposed")
	}
	snap.Persistent.PCRPolicy[0] ^= 1
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	ready := tpmsimtest.Checkpoint(t, d)
	if other, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).With(ready).Open(); !errors.Is(err, tpmsim.ErrState) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("PCR group mismatch: %v", err)
	}
	restored, err := tpmsim.NewBuilder().Profile(profile).With(ready).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	tr = restored.Transport()
	_, err = (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(23)}).Execute(tr)
	wantPolicyRC(t, "password under group policy", err, uint32(tpm2.TPMRCAuthType))
	wantPolicyRC(t, "password change under group policy", policy.SetPCRAuthValue(tr, 23, nil, nil), uint32(tpm2.TPMRCAuthType))
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCPCRReset}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	handle := tpm2.AuthHandle{Handle: 23, Auth: newRawPolicySession(ps, true, nil)}
	if _, err := (tpm2.PCRReset{PCRHandle: handle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if err := policy.SetPCRAuthPolicy(tr, nil, 23, tpm2.TPMAlgNull, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(23)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
}

func TestPCRAuthRefusals(t *testing.T) {
	for _, indices := range [][]int{nil, {-1}, {0, 24}} {
		if d, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPCRAuthGroup(indices...)).Open(); err == nil {
			d.Close()
			t.Fatalf("accepted group %v", indices)
		}
	}
	tr := tpmsimtest.NewPlatform(t).Transport()
	wantPolicyRC(t, "not a member", policy.SetPCRAuthValue(tr, 7, nil, nil), 0x84)
	wantPolicyRC(t, "wrong group", policy.SetPCRAuthPolicy(tr, nil, 7, tpm2.TPMAlgNull, nil), 0x3c4)
	wantPolicyRC(t, "bad hash", policy.SetPCRAuthPolicy(tr, nil, 20, tpm2.TPMAlgRSA, nil), 0x2c3)
	wantPolicyRC(t, "nonempty NULL", policy.SetPCRAuthPolicy(tr, nil, 20, tpm2.TPMAlgNull, []byte{1}), 0x1d5)
	wantPolicyRC(t, "oversized", policy.SetPCRAuthValue(tr, 20, nil, make([]byte, 65)), 0x1d5)
	wantPolicyRC(t, "retry", policy.SetPCRAuthValue(tr, 20, nil, []byte("ok")), 0)
	_, err := (tpm2.PCRReset{PCRHandle: tpm2.AuthHandle{Handle: 20, Auth: tpm2.PasswordAuth([]byte("ok"))}}).Execute(tr)
	wantPolicyRC(t, "locality after authorization", err, uint32(tpm2.TPMRCLocality))
}

func TestPCRGroupProtectsMeasurements(t *testing.T) {
	d := extensionDevice(t, tpmsim.DefaultProfile().WithPCRAuthGroup(23))
	tr := d.Transport()
	secret := []byte("secret")
	if err := policy.SetPCRAuthValue(tr, 23, nil, secret); err != nil {
		t.Fatal(err)
	}
	before, _ := pcrEventReadPCR(t, d, 23)
	digest := sha256.Sum256([]byte("boot"))
	extend := tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(23), Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: digest[:]}}}}
	_, err := extend.Execute(tr)
	wantPolicyRC(t, "extend", err, 0x9a2)
	_, err = (tpm2.PCREvent{PCRHandle: tpm2.TPMHandle(23)}).Execute(tr)
	wantPolicyRC(t, "event", err, 0x9a2)
	start, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgNull}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := sequenceTestSend(t, d, sequenceTestEventFrame(23, start.SequenceHandle, nil, nil))
	if rc != 0x9a2 {
		t.Fatalf("EventSequenceComplete rc=%#x, want BAD_AUTH on session 1", rc)
	}
	rc, _ = sequenceTestSend(t, d, sequenceTestEventFrame(tpm2.TPMRHNull, start.SequenceHandle, nil, nil))
	if rc != 0 {
		t.Fatalf("event sequence unavailable after refusal: %#x", rc)
	}
	after, _ := pcrEventReadPCR(t, d, 23)
	if before != after {
		t.Fatal("a refused command advanced the PCR generation")
	}
	extend.PCRHandle = tpm2.AuthHandle{Handle: 23, Auth: tpm2.PasswordAuth(secret)}
	if _, err := extend.Execute(tr); err != nil {
		t.Fatal(err)
	}
	after, _ = pcrEventReadPCR(t, d, 23)
	if after != before+1 {
		t.Fatal("expected exactly one extension")
	}
}

func TestPCRPolicyImageKeyFamilies(t *testing.T) {
	source := dsaDevice(t, true)
	digest := sha256.Sum256([]byte("test policy"))
	if err := policy.SetPCRAuthPolicy(source.Transport(), nil, 20, tpm2.TPMAlgSHA256, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	image := tpmsimtest.Checkpoint(t, source)
	if other, err := tpmsim.NewBuilder().WithMLKEM().With(image).Open(); !errors.Is(err, tpmsim.ErrState) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("missing key family: %v", err)
	}
	restored := dsaDevice(t, true, image)
	snapshot, err := restored.Snapshot()
	if err != nil || !bytes.Equal(snapshot.Persistent.PCRPolicy, digest[:]) {
		t.Fatalf("restored policy: %x, error %v", snapshot.Persistent.PCRPolicy, err)
	}
}
