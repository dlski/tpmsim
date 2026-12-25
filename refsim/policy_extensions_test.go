package refsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestPCRGroupCommands(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			rsp, err := (tpm2.GetCapability{Capability: tpm2.TPMCapPCRProperties, Property: uint32(tpm2.TPMPTPCRPolicy), PropertyCount: 2}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			props, err := rsp.CapabilityData.Data.PCRProperties()
			if err != nil || len(props.PCRProperty) != 2 {
				t.Fatalf("PCR group properties: %v", err)
			}
			want := []byte{0, 0, 0x70}
			if engine == "swtpm" {
				want[2] = 0
			}
			for i, tag := range []tpm2.TPMPTPCR{tpm2.TPMPTPCRPolicy, tpm2.TPMPTPCRAuth} {
				got := props.PCRProperty[i]
				if got.Tag != tag || !bytes.Equal(got.PCRSelect, want) {
					t.Fatalf("PCR group %#x: %+v", tag, got)
				}
			}
			if engine == "swtpm" {
				// This build advertises both commands with no eligible registers.
				if rc := peerRC(t, policy.SetPCRAuthValue(tr, 20, nil, nil)); rc != 0x84 {
					t.Fatalf("no auth group: %#x", rc)
				}
				if rc := peerRC(t, policy.SetPCRAuthPolicy(tr, nil, 20, tpm2.TPMAlgSHA256, make([]byte, 32))); rc != 0x3c4 {
					t.Fatalf("no policy group: %#x", rc)
				}
				return
			}
			checkPCRGroup(t, tr)
		})
	}
}

func checkPCRGroup(t *testing.T, tr transport.TPM) {
	t.Helper()
	secret := []byte("first")
	if err := policy.SetPCRAuthValue(tr, 20, nil, secret); err != nil {
		t.Fatalf("set PCR 20: %v", err)
	}
	if rc := peerRC(t, policy.SetPCRAuthValue(tr, 22, nil, nil)); rc != 0x9a2 {
		t.Fatalf("empty password on PCR 22: %#x", rc)
	}
	if err := policy.SetPCRAuthValue(tr, 21, tpm2.PasswordAuth(secret), nil); err != nil {
		t.Fatalf("clear from PCR 21: %v", err)
	}
	if rc := peerRC(t, policy.SetPCRAuthPolicy(tr, nil, 20, tpm2.TPMAlgSHA256, []byte{1})); rc != 0x1d5 {
		t.Fatalf("short policy: %#x", rc)
	}
	if err := policy.SetPCRAuthPolicy(tr, nil, 20, tpm2.TPMAlgSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if rc := peerRC(t, policy.SetPCRAuthValue(tr, 22, nil, nil)); rc != uint32(tpm2.TPMRCAuthType) {
		t.Fatalf("password under active group policy: %#x", rc)
	}
	if err := policy.SetPCRAuthPolicy(tr, nil, 21, tpm2.TPMAlgNull, nil); err != nil {
		t.Fatal(err)
	}
	if err := policy.SetPCRAuthValue(tr, 22, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFWTPMPolicy(t *testing.T) {
	t.Run("tpmsim", func(t *testing.T) {
		d, err := tpmsim.NewBuilder().WithPolicyExtensions().Open()
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		checkPolicyExtensions(t, d.Transport())
	})
	t.Run("wolfTPM", func(t *testing.T) {
		bin := os.Getenv("TPMSIM_FWTPM")
		if bin == "" {
			t.Skip("set TPMSIM_FWTPM to the pinned fwTPM server")
		}
		checkPolicyExtensions(t, startFWTPM(t, bin))
	})
}

func checkPolicyExtensions(t *testing.T, tr transport.TPM) {
	const prop = uint32(tpm2.TPMPTManufacturer)
	rsp, err := (tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: prop, PropertyCount: 1}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil || len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != tpm2.TPMPTManufacturer {
		t.Fatalf("manufacturer: %v", err)
	}
	value := binary.BigEndian.AppendUint32(nil, props.TPMProperty[0].Value)
	for _, kind := range []tpm2.TPMSE{tpm2.TPMSETrial, tpm2.TPMSEPolicy} {
		ps := startPolicyStateSession(t, tr, kind)
		if kind == tpm2.TPMSEPolicy {
			wrong := []byte{^value[0]}
			err := policy.Capability(tr, ps, tpm2.TPMCapTPMProperties, prop, 4, tpm2.TPMEOEq, wrong)
			if peerRC(t, err) != uint32(tpm2.TPMRCPolicy) || readPolicyStateDigest(t, tr, ps) != [32]byte{} {
				t.Fatalf("capability mismatch: %v", err)
			}
		}
		if err := policy.Capability(tr, ps, tpm2.TPMCapTPMProperties, prop, 4, tpm2.TPMEOEq, value); err != nil {
			t.Fatal(err)
		}
		arg := policyStateHash(value, []byte{0, 4, 0, 0, 0, 0, 0, 6}, binary.BigEndian.AppendUint32(nil, prop))
		want := policyStateHash(make([]byte, 32), policyCCBytes(0x19b), arg[:])
		if got := readPolicyStateDigest(t, tr, ps); got != want {
			t.Fatal("capability digest")
		}
		ph := sha256.Sum256(policyCCBytes(tpm2.TPMCCPCRReset))
		if err := policy.Parameters(tr, ps, ph[:]); err != nil {
			t.Fatal(err)
		}
		want = policyStateHash(want[:], policyCCBytes(0x19c), ph[:])
		if got := readPolicyStateDigest(t, tr, ps); got != want {
			t.Fatal("parameters digest")
		}
		if rc := peerRC(t, policy.Parameters(tr, ps, ph[:])); rc != uint32(tpm2.TPMRCCPHash) {
			t.Fatalf("second parameter hash: %#x", rc)
		}
		if got := readPolicyStateDigest(t, tr, ps); got != want {
			t.Fatal("refusal changed digest")
		}
		if _, err := (tpm2.FlushContext{FlushHandle: ps}).Execute(tr); err != nil {
			t.Fatal(err)
		}
	}
}
