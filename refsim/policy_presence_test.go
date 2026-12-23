package refsim

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func policyPresenceNV(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, policy, payload []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		Attributes: tpm2.TPMANV{
			OwnerRead: true, OwnerWrite: true,
			PolicyRead: true, PolicyWrite: true, NoDA: true,
		},
		DataSize: uint16(len(payload)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NVDefineSpace(0x%x): %v", uint32(idx), err)
	}
	public, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NVReadPublic(0x%x): %v", uint32(idx), err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: public.NVName}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: append([]byte(nil), payload...)},
	}).Execute(tr); err != nil {
		t.Fatalf("NVWrite(0x%x): %v", uint32(idx), err)
	}
	public, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NVReadPublic after write(0x%x): %v", uint32(idx), err)
	}
	named.Name = public.NVName
	return named
}

func policyPresenceErrRC(err error) uint32 {
	if err == nil {
		return 0
	}
	if rc, ok := err.(tpm2.TPMRC); ok {
		return uint32(rc)
	}
	return 0xffffffff
}

func TestPolicyPresenceOnEngines(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			zero := [32]byte{}
			dPP := policyStateHash(zero[:], policyCCBytes(tpm2.TPMCCPolicyPhysicalPresence))
			wantPP := uint32(tpm2.TPMRCPP) | 0x800 | 1<<8

			t.Run("trial digest and guard", func(t *testing.T) {
				trial := startPolicyStateSession(t, tr, tpm2.TPMSETrial)
				defer func() { (tpm2.FlushContext{FlushHandle: trial}).Execute(tr) }()
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyPhysicalPresence, trial, nil); rc != 0 {
					t.Fatalf("trial PolicyPhysicalPresence: %v", rc)
				}
				if got := readPolicyStateDigest(t, tr, trial); got != dPP {
					t.Fatalf("trial digest = %x, want %x", got, dPP)
				}
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyPhysicalPresence, trial, []byte{0}); rc != tpm2.TPMRCSize {
					t.Fatalf("trailing parameter rc=%v, want TPM_RC_SIZE", rc)
				}
				if got := readPolicyStateDigest(t, tr, trial); got != dPP {
					t.Fatalf("trailing refusal changed digest to %x", got)
				}
			})

			t.Run("saved policy use", func(t *testing.T) {
				payload := []byte("ppnv")
				named := policyPresenceNV(t, tr, 0x01500090, dPP[:], payload)
				ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyPhysicalPresence, ps, nil); rc != 0 {
					t.Fatalf("PolicyPhysicalPresence: %v", rc)
				}
				saved, err := (tpm2.ContextSave{SaveHandle: ps}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				ps = loaded.LoadedHandle
				defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
				if got := readPolicyStateDigest(t, tr, ps); got != dPP {
					t.Fatalf("loaded digest = %x, want %x", got, dPP)
				}
				data, err := protectedPolicyLockoutRawRead(tr, named, protectedPolicyLockoutRawPolicySession(ps, nil), len(payload))
				if engine == "Microsoft" {
					// Expect asserted presence in this
					// Microsoft test configuration.
					if err != nil || !bytes.Equal(data, payload) {
						t.Fatalf("follow-up authorization: %q, %v", data, err)
					}
					if got := readPolicyStateDigest(t, tr, ps); got != zero {
						t.Fatalf("successful use left digest %x", got)
					}
					return
				}
				if got := policyPresenceErrRC(err); got != wantPP {
					t.Fatalf("follow-up authorization rc=0x%03x, want 0x%03x (err %v)", got, wantPP, err)
				}
				if got := readPolicyStateDigest(t, tr, ps); got != dPP {
					t.Fatalf("refused use changed digest from %x to %x", dPP, got)
				}
			})

			t.Run("restart clears and authorizes", func(t *testing.T) {
				payload := []byte("ok")
				dCC := policyStateHash(zero[:],
					policyCCBytes(tpm2.TPMCCPolicyCommandCode), policyCCBytes(tpm2.TPMCCNVRead))
				named := policyPresenceNV(t, tr, 0x01500091, dCC[:], payload)
				ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyPhysicalPresence, ps, nil); rc != 0 {
					t.Fatalf("PolicyPhysicalPresence: %v", rc)
				}
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); rc != 0 {
					t.Fatalf("PolicyRestart: %v", rc)
				}
				if got := readPolicyStateDigest(t, tr, ps); got != zero {
					t.Fatalf("PolicyRestart digest = %x, want zero", got)
				}
				if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCNVRead}).Execute(tr); err != nil {
					t.Fatalf("PolicyCommandCode: %v", err)
				}
				data, err := protectedPolicyLockoutRawRead(tr, named, protectedPolicyLockoutRawPolicySession(ps, nil), len(payload))
				if err != nil || !bytes.Equal(data, payload) {
					t.Fatalf("follow-up authorization after restart: %q, %v", data, err)
				}
				if got := readPolicyStateDigest(t, tr, ps); got != zero {
					t.Fatalf("successful use left digest %x", got)
				}
			})

			t.Run("policy or preserves", func(t *testing.T) {
				payload := []byte("por")
				other := bytes.Repeat([]byte{0x5a}, 32)
				dOR := policyStateHash(zero[:], policyCCBytes(tpm2.TPMCCPolicyOR), dPP[:], other)
				named := policyPresenceNV(t, tr, 0x01500092, dOR[:], payload)
				ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
				if rc := policyResult(t, tr, tpm2.TPMCCPolicyPhysicalPresence, ps, nil); rc != 0 {
					t.Fatalf("PolicyPhysicalPresence: %v", rc)
				}
				if _, err := (tpm2.PolicyOr{
					PolicySession: ps,
					PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{
						{Buffer: dPP[:]}, {Buffer: other},
					}},
				}).Execute(tr); err != nil {
					t.Fatalf("PolicyOr: %v", err)
				}
				if got := readPolicyStateDigest(t, tr, ps); got != dOR {
					t.Fatalf("PolicyOR digest = %x, want %x", got, dOR)
				}
				data, err := protectedPolicyLockoutRawRead(tr, named, protectedPolicyLockoutRawPolicySession(ps, nil), len(payload))
				if engine == "Microsoft" {
					if err != nil || !bytes.Equal(data, payload) {
						t.Fatalf("use after OR: %q, %v", data, err)
					}
					return
				}
				if got := policyPresenceErrRC(err); got != wantPP {
					t.Fatalf("use after OR rc=0x%03x, want 0x%03x (err %v)", got, wantPP, err)
				}
				if got := readPolicyStateDigest(t, tr, ps); got != dOR {
					t.Fatalf("refused use after OR changed digest from %x to %x", dOR, got)
				}
			})
		})
	}
}
