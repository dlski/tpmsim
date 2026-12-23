package main

import (
	"bytes"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func TestPlatformDemoStateAndTrace(t *testing.T) {
	device, err := openDevice(1024, true, "platform")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer device.Close()

	if err := platformDemo(device); err != nil {
		t.Fatalf("platformDemo: %v", err)
	}
	snap, err := device.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	if !snap.Instance.Profile.PlatformCommands {
		t.Fatal("platform profile is not active")
	}
	if len(snap.Startup.Objects) != 0 {
		t.Fatalf("transient objects = %d, want owner parent flushed", len(snap.Startup.Objects))
	}
	if len(snap.Persistent.Objects) != 1 {
		t.Fatalf("persistent objects = %d, want one owner parent", len(snap.Persistent.Objects))
	}
	parent := snap.Persistent.Objects[0]
	if parent.Handle != uint32(platformPersistentHandle) || parent.Hierarchy != uint32(tpm2.TPMRHOwner) {
		t.Fatalf("persistent parent = {handle:%#x hierarchy:%#x}", parent.Handle, parent.Hierarchy)
	}
	if parent.Lifetime == 0 || len(parent.Name) == 0 {
		t.Fatalf("persistent parent lacks lifetime or name: %+v", parent)
	}

	var nv inspect.NV
	for _, index := range snap.Persistent.NV {
		if index.Index == uint32(platformCounterIndex) {
			nv = index
		}
	}
	if nv.Index != uint32(platformCounterIndex) || nv.Kind != uint8(tpm2.TPMNTCounter) ||
		!nv.Written || !nv.WriteLocked || nv.ReadLocked {
		t.Fatalf("NV counter = %+v", nv)
	}

	if len(snap.Startup.Sessions) != 1 {
		t.Fatalf("active sessions = %d, want one policy session", len(snap.Startup.Sessions))
	}
	sess := snap.Startup.Sessions[0]
	if sess.Type != inspect.SessionPolicy || sess.Hash != uint16(tpm2.TPMAlgSHA256) ||
		sess.CommandCode != uint32(tpm2.TPMCCUnseal) {
		t.Fatalf("policy session = %+v", sess)
	}
	if snap.Startup.PCRUpdateCounter == 0 || sess.PCRCounter != snap.Startup.PCRUpdateCounter {
		t.Fatalf("session PCR generation = %d, device generation = %d", sess.PCRCounter, snap.Startup.PCRUpdateCounter)
	}
	if len(sess.PolicyDigest) != 32 || bytes.Equal(sess.PolicyDigest, make([]byte, 32)) {
		t.Fatalf("policy digest = %x", sess.PolicyDigest)
	}

	if len(snap.Startup.SavedSessions) != 1 {
		t.Fatalf("saved sessions = %d, want one reservation", len(snap.Startup.SavedSessions))
	}
	saved := snap.Startup.SavedSessions[0]
	if saved.Handle == sess.Handle || saved.Sequence == 0 || saved.Lifetime == 0 {
		t.Fatalf("saved session = %+v, active handle = %#x", saved, sess.Handle)
	}

	var sawPCR7 bool
	for _, p := range snap.Startup.PCRs {
		if p.Bank == uint16(tpm2.TPMAlgSHA256) && p.Index == 7 {
			sawPCR7 = len(p.Value) == 32 && !bytes.Equal(p.Value, make([]byte, 32))
		}
	}
	if !sawPCR7 {
		t.Fatal("SHA256 PCR7 was not extended")
	}

	page, err := device.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	if !page.Enabled || page.Closed || page.Expired || page.Missed != 0 || len(page.Records) == 0 {
		t.Fatalf("unexpected trace page: %+v", page)
	}

	var (
		evict, flush, pcrExtend, policyPCR, policyCC, contextSave bool
		nvDefine, nvLock, nvRefusal, nvRead                       bool
		increments, nvWrites, policyEffects                       int
		parentAllocated, savedLinked, lockEffect                  bool
	)
	for _, rec := range page.Records {
		switch rec.CommandName {
		case "TPM2_EvictControl":
			evict = rec.RC == 0
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectAllocated && e.Handle == parent.Handle && e.Lifetime == parent.Lifetime {
					parentAllocated = true
				}
			}
		case "TPM2_FlushContext":
			flush = rec.RC == 0
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectFlushed {
					flush = true
				}
			}
		case "TPM2_PCR_Extend":
			if rec.RC != 0 {
				t.Fatalf("PCR_Extend trace RC = %#x", rec.RC)
			}
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectPCR && e.Bank == uint16(tpm2.TPMAlgSHA256) && e.PCRIndex == 7 {
					pcrExtend = true
				}
			}
		case "TPM2_PolicyPCR":
			if rec.RC != 0 {
				t.Fatalf("PolicyPCR trace RC = %#x", rec.RC)
			}
			policyPCR = true
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectPolicyDigest && e.Handle == sess.Handle && e.Lifetime == sess.Lifetime {
					policyEffects++
				}
			}
		case "TPM2_PolicyCommandCode":
			if rec.RC != 0 {
				t.Fatalf("PolicyCommandCode trace RC = %#x", rec.RC)
			}
			policyCC = true
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectPolicyDigest && e.Handle == sess.Handle && e.Lifetime == sess.Lifetime &&
					bytes.Equal(e.Digest, sess.PolicyDigest) {
					policyEffects++
				}
			}
		case "TPM2_ContextSave":
			if rec.RC != 0 {
				t.Fatalf("ContextSave trace RC = %#x", rec.RC)
			}
			contextSave = true
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectContextSaved && e.Handle == saved.Handle && e.Lifetime == saved.Lifetime {
					savedLinked = true
				}
			}
		case "TPM2_NV_DefineSpace":
			nvDefine = rec.RC == 0
		case "TPM2_NV_Increment":
			if rec.RC == 0 {
				increments++
			} else if rec.RC == uint32(tpm2.TPMRCNVLocked) {
				nvRefusal = true
			} else {
				t.Fatalf("NV_Increment trace RC = %#x", rec.RC)
			}
		case "TPM2_NV_WriteLock":
			if rec.RC != 0 {
				t.Fatalf("NV_WriteLock trace RC = %#x", rec.RC)
			}
			nvLock = true
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectNVWriteLocked && e.NVIndex == uint32(platformCounterIndex) {
					lockEffect = true
				}
			}
		case "TPM2_NV_Read":
			if rec.RC != 0 {
				t.Fatalf("NV_Read trace RC = %#x", rec.RC)
			}
			nvRead = true
		}
		for _, e := range rec.Effects {
			if e.Kind == inspect.EffectNVWritten && e.NVIndex == uint32(platformCounterIndex) {
				nvWrites++
			}
		}
	}
	if !evict || !parentAllocated {
		t.Fatalf("persistent parent trace missing: evict=%t allocated=%t", evict, parentAllocated)
	}
	if !flush {
		t.Fatal("transient owner parent flush is missing from trace")
	}
	if !pcrExtend {
		t.Fatal("PCR7 extension is missing from trace")
	}
	if !policyPCR || !policyCC || policyEffects < 2 {
		t.Fatalf("policy trace incomplete: pcr=%t cc=%t effects=%d", policyPCR, policyCC, policyEffects)
	}
	if !contextSave || !savedLinked {
		t.Fatalf("saved session trace incomplete: save=%t linked=%t", contextSave, savedLinked)
	}
	if !nvDefine || increments != 2 || nvWrites != 2 {
		t.Fatalf("NV counter trace incomplete: define=%t increments=%d writes=%d", nvDefine, increments, nvWrites)
	}
	if !nvLock || !lockEffect || !nvRefusal || !nvRead {
		t.Fatalf("NV lock/read trace incomplete: lock=%t effect=%t refusal=%t read=%t", nvLock, lockEffect, nvRefusal, nvRead)
	}
}
