package refsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// A policy rotates the index credential. The old credential now counts
// against the device threshold, even though the public Name is unchanged.
func TestNVAuthorizationLifecycle(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			var limits []byte
			for _, n := range []uint32{2, 600, 900} {
				limits = binary.BigEndian.AppendUint32(limits, n)
			}
			hierarchyRaw(t, tr, tpm2.TPMCCDictionaryAttackParameters, tpm2.TPMRHLockout, limits)
			checkLockout(t, tr, 0)
			const idx tpm2.TPMHandle = 0x01500131
			old, next := []byte("original"), []byte("rotated")
			data := []byte("nv fixture")
			policy := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyCommandCode), policyCCBytes(tpm2.TPMCCNVChangeAuth))
			pub := tpm2.TPMSNVPublic{
				NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, AuthPolicy: tpm2.TPM2BDigest{Buffer: policy[:]},
				Attributes: tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, DataSize: uint16(len(data)),
			}
			if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, Auth: tpm2.TPM2BAuth{Buffer: old}, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			index := func() tpm2.NamedHandle {
				t.Helper()
				rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
			}
			if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: index(), Data: tpm2.TPM2BMaxNVBuffer{Buffer: data}}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			written := index()
			read := func(password []byte, want error) {
				t.Helper()
				rsp, err := (tpm2.NVRead{
					AuthHandle: tpm2.AuthHandle{Handle: idx, Name: written.Name, Auth: tpm2.PasswordAuth(password)},
					NVIndex:    written, Size: uint16(len(data)),
				}).Execute(tr)
				if !errors.Is(err, want) {
					t.Fatalf("read: %v, want %v", err, want)
				}
				if err == nil && !bytes.Equal(rsp.Data.Buffer, data) {
					t.Fatal("NV contents changed")
				}
			}
			read(old, nil)
			ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
			if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCNVChangeAuth}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			session := tpm2.TPMSAuthCommand{Handle: ps, Nonce: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x22}, 32)}}
			if rc := authResult(t, tr, tpm2.TPMCCNVChangeAuth, []tpm2.TPMHandle{idx}, []tpm2.TPMSAuthCommand{session}, tpm2.Marshal(tpm2.TPM2BAuth{Buffer: next})); rc != 0 {
				t.Fatalf("NV_ChangeAuth: %v", rc)
			}
			if !bytes.Equal(index().Name.Buffer, written.Name.Buffer) {
				t.Fatal("NV Name changed on rotation")
			}
			read(next, nil)
			read(old, tpm2.TPMRCAuthFail)
			checkLockout(t, tr, 1)
			read(old, tpm2.TPMRCAuthFail)
			checkLockout(t, tr, 2)
			read(next, tpm2.TPMRCLockout)
			hierarchyRaw(t, tr, tpm2.TPMCCDictionaryAttackLockReset, tpm2.TPMRHLockout, nil)
			checkLockout(t, tr, 0)
			read(next, nil)
		})
	}
}

func checkLockout(t *testing.T, tr transport.TPM, failures uint32) {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTLockoutCounter), PropertyCount: 4,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatal(err)
	}
	if len(props.TPMProperty) != 4 {
		t.Fatalf("incomplete lockout properties: %+v", props)
	}
	for i, want := range []uint32{failures, 2, 600, 900} {
		id := tpm2.TPMPTLockoutCounter + tpm2.TPMPT(i)
		if p := props.TPMProperty[i]; p.Property != id || p.Value != want {
			t.Fatalf("property %#x: want %d, got %+v", id, want, p)
		}
	}
}
