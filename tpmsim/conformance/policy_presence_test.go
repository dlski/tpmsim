package conformance_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func policyPresenceRC(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle, params []byte) uint32 {
	t.Helper()
	return rawPolicyRC(t, tr, tpm2.TPMCCPolicyPhysicalPresence, ps, params)
}

func policyPresenceCC(cc tpm2.TPMCC) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(cc))
}

func policyPresenceNV(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, policy, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		DataSize:   uint16(len(data)),
		Attributes: tpm2.TPMANV{
			OwnerRead: true, OwnerWrite: true,
			PolicyRead: true, PolicyWrite: true, NoDA: true,
		},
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
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: append([]byte(nil), data...)},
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

func policyPresenceNVRead(tr transport.TPM, named tpm2.NamedHandle, ps tpm2.TPMHandle, size int) ([]byte, error) {
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: newRawPolicySession(ps, true, nil)},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), rsp.Data.Buffer...), nil
}

func TestPolicyPresenceDigestGuardsAndTrial(t *testing.T) {
	off := openBasicProfile(t, tpmsim.DefaultProfile(), tpmsim.WithSeed([]byte("presence-off")))
	offTR := off.Transport()
	offPS := startPolicySession(t, offTR, tpm2.TPMSEPolicy)
	if got := policyPresenceRC(t, offTR, offPS, nil); got != uint32(tpm2.TPMRCCommandCode) {
		t.Fatalf("default profile rc=0x%03x, want TPM_RC_COMMAND_CODE", got)
	}

	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("presence-digest")))
	tr := s.Transport()
	zero := make([]byte, 32)

	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		t.Run(typ.name, func(t *testing.T) {
			ps := startPolicySession(t, tr, typ.typ)
			if got := policyPresenceRC(t, tr, ps, nil); got != 0 {
				t.Fatalf("PolicyPhysicalPresence rc=0x%03x", got)
			}
			d1 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(zero, tpm2.TPMCCPolicyPhysicalPresence, nil); !bytes.Equal(d1, want) {
				t.Fatalf("digest = %x, want %x", d1, want)
			}
			if got := policyPresenceRC(t, tr, ps, nil); got != 0 {
				t.Fatalf("repeat PolicyPhysicalPresence rc=0x%03x", got)
			}
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyPhysicalPresence, nil); !bytes.Equal(policyDigest(t, tr, ps), want) {
				t.Fatalf("repeat digest mismatch")
			}
			before := policyDigest(t, tr, ps)
			if got := policyPresenceRC(t, tr, ps, []byte{0}); got != uint32(tpm2.TPMRCSize) {
				t.Fatalf("trailing parameter rc=0x%03x, want 0x%03x", got, uint32(tpm2.TPMRCSize))
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, before) {
				t.Fatalf("trailing refusal changed digest to %x", got)
			}
		})
	}

	t.Run("hmac type", func(t *testing.T) {
		rsp, err := (tpm2.StartAuthSession{
			TPMKey:      tpm2.TPMRHNull,
			Bind:        tpm2.TPMRHNull,
			NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
			SessionType: tpm2.TPMSEHMAC,
			Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
			AuthHash:    tpm2.TPMAlgSHA256,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("StartAuthSession(HMAC): %v", err)
		}
		want := uint32(tpm2.TPMRCHandle) | 1<<8
		if got := policyPresenceRC(t, tr, rsp.SessionHandle, nil); got != want {
			t.Fatalf("HMAC session rc=0x%03x, want 0x%03x", got, want)
		}
	})
}

func TestPolicyPresenceDeferredUseLifecycle(t *testing.T) {
	s, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Inspect().With(tpmsim.WithSeed([]byte("presence-use"))).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkPresence := func(want bool) {
		t.Helper()
		snap, err := s.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sessions := snap.Startup.Sessions
		if len(sessions) != 1 || sessions[0].RequiresPhysicalPresence != want {
			t.Fatalf("want one session with physical presence requirement %t, got %+v", want, sessions)
		}
	}
	tr := s.Transport()
	zero := make([]byte, 32)
	dPP := assertPolicyHash(zero, tpm2.TPMCCPolicyPhysicalPresence, nil)
	payload := []byte("ppnv")
	nv := policyPresenceNV(t, tr, 0x01500080, dPP, payload)
	wantPP := uint32(tpm2.TPMRCPP) | 0x800 | 1<<8 // TPM_RC_PP with session 1

	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if got := policyPresenceRC(t, tr, ps, nil); got != 0 {
		t.Fatalf("PolicyPhysicalPresence rc=0x%03x", got)
	}
	if data, err := policyPresenceNVRead(tr, nv, ps, len(payload)); policyRawRC(err) != wantPP {
		t.Fatalf("policy use rc=0x%03x data=%q err=%v, want 0x%03x", policyRawRC(err), data, err, wantPP)
	}
	if got := policyDigest(t, tr, ps); !bytes.Equal(got, dPP) {
		t.Fatalf("PP refusal changed digest to %x", got)
	}

	checkPresence(true)

	// ContextSave/ContextLoad must carry the deferred assertion.
	saved, err := (tpm2.ContextSave{SaveHandle: ps}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextSave: %v", err)
	}
	loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextLoad: %v", err)
	}
	ps = loaded.LoadedHandle
	checkPresence(true)
	if got := policyDigest(t, tr, ps); !bytes.Equal(got, dPP) {
		t.Fatalf("loaded digest = %x, want %x", got, dPP)
	}
	if _, err := policyPresenceNVRead(tr, nv, ps, len(payload)); policyRawRC(err) != wantPP {
		t.Fatalf("loaded policy use rc=0x%03x err=%v, want 0x%03x", policyRawRC(err), err, wantPP)
	}

	// PolicyRestart clears the assertion; a different policy then authorizes.
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); got != 0 {
		t.Fatalf("PolicyRestart rc=0x%03x", got)
	}
	checkPresence(false)
	dCC := assertPolicyHash(zero, tpm2.TPMCCPolicyCommandCode, policyPresenceCC(tpm2.TPMCCNVRead))
	nv2 := policyPresenceNV(t, tr, 0x01500081, dCC, []byte("ok"))
	if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, policyPresenceCC(tpm2.TPMCCNVRead)); got != 0 {
		t.Fatalf("PolicyCommandCode rc=0x%03x", got)
	}
	data, err := policyPresenceNVRead(tr, nv2, ps, 2)
	if err != nil || string(data) != "ok" {
		t.Fatalf("follow-up authorization data=%q err=%v", data, err)
	}
	if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
		t.Fatalf("successful use left digest %x, want zero", got)
	}

	// PolicyOR preserves the deferred assertion.
	other := bytes.Repeat([]byte{0x5a}, 32)
	dOR := assertPolicyHash(zero, tpm2.TPMCCPolicyOR, append(append([]byte(nil), dPP...), other...))
	nvOR := policyPresenceNV(t, tr, 0x01500082, dOR, payload)
	psOR := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if got := policyPresenceRC(t, tr, psOR, nil); got != 0 {
		t.Fatalf("PolicyPhysicalPresence before OR rc=0x%03x", got)
	}
	if _, err := (tpm2.PolicyOr{
		PolicySession: psOR,
		PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{
			{Buffer: dPP}, {Buffer: other},
		}},
	}).Execute(tr); err != nil {
		t.Fatalf("PolicyOR: %v", err)
	}
	if got := policyDigest(t, tr, psOR); !bytes.Equal(got, dOR) {
		t.Fatalf("PolicyOR digest = %x, want %x", got, dOR)
	}
	if _, err := policyPresenceNVRead(tr, nvOR, psOR, len(payload)); policyRawRC(err) != wantPP {
		t.Fatalf("policy use after OR rc=0x%03x err=%v, want 0x%03x", policyRawRC(err), err, wantPP)
	}
}
