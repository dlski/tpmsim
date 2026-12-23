package conformance_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func dupPolicyB2(data []byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
	return append(p, data...)
}

func dupPolicyParams(objectName, newParentName []byte, includeObject byte) []byte {
	p := dupPolicyB2(objectName)
	p = append(p, dupPolicyB2(newParentName)...)
	return append(p, includeObject)
}

// dupPolicyName builds a 34-byte SHA-256 TPM Name (algorithm prefix + digest).
func dupPolicyName(fill byte) []byte {
	name := make([]byte, 2+32)
	binary.BigEndian.PutUint16(name[:2], uint16(tpm2.TPMAlgSHA256))
	for i := 2; i < len(name); i++ {
		name[i] = fill
	}
	return name
}

func TestPolicyDuplicationSelectDigestAndCalculator(t *testing.T) {
	off := openBasicProfile(t, tpmsim.DefaultProfile(), tpmsim.WithSeed([]byte("policy-dup-off")))
	offTR := off.Transport()
	offPS := startPolicySession(t, offTR, tpm2.TPMSEPolicy)
	obj, parent := dupPolicyName(0x11), dupPolicyName(0x22)
	if got := rawPolicyRC(t, offTR, tpm2.TPMCCPolicyDuplicationSelect, offPS, dupPolicyParams(obj, parent, 1)); got != uint32(tpm2.TPMRCCommandCode) {
		t.Fatalf("default profile rc=0x%03x, want TPM_RC_COMMAND_CODE", got)
	}

	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-dup")))
	tr := s.Transport()
	zero := make([]byte, 32)
	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		for _, include := range []bool{false, true} {
			includeByte := byte(0)
			if include {
				includeByte = 1
			}
			body := make([]byte, 0, len(obj)+len(parent)+1)
			if include {
				body = append(body, obj...)
			}
			body = append(body, parent...)
			body = append(body, includeByte)
			want := assertPolicyHash(zero, tpm2.TPMCCPolicyDuplicationSelect, body)
			params := dupPolicyParams(obj, parent, includeByte)

			t.Run(fmt.Sprintf("%s/typed/includeObject=%t", typ.name, include), func(t *testing.T) {
				ps := startPolicySession(t, tr, typ.typ)
				pds := tpm2.PolicyDuplicationSelect{
					PolicySession: ps,
					ObjectName:    tpm2.TPM2BName{Buffer: obj},
					NewParentName: tpm2.TPM2BName{Buffer: parent},
					IncludeObject: include,
				}
				if _, err := pds.Execute(tr); err != nil {
					t.Fatalf("typed PolicyDuplicationSelect: %v", err)
				}
				got := policyDigest(t, tr, ps)
				if !bytes.Equal(got, want) {
					t.Fatalf("digest = %x, want wire formula %x", got, want)
				}
				calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
				if err != nil {
					t.Fatal(err)
				}
				if err := pds.Update(calc); err != nil {
					t.Fatalf("calculator: %v", err)
				}
				if !bytes.Equal(got, calc.Hash().Digest) {
					t.Fatalf("digest = %x, want calculator %x", got, calc.Hash().Digest)
				}

				// The union slot and command code are both occupied after success.
				digest := bytes.Repeat([]byte{0x55}, 32)
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCpHash, ps, dupPolicyB2(digest)); rc != uint32(tpm2.TPMRCCPHash) {
					t.Fatalf("PolicyCpHash after duplication select rc=0x%03x, want TPM_RC_CPHASH", rc)
				}
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, dupPolicyB2(digest)); rc != uint32(tpm2.TPMRCCPHash) {
					t.Fatalf("PolicyNameHash after duplication select rc=0x%03x, want TPM_RC_CPHASH", rc)
				}
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, dupPolicyB2(digest)); rc != uint32(tpm2.TPMRCCPHash) {
					t.Fatalf("PolicyTemplate after duplication select rc=0x%03x, want TPM_RC_CPHASH", rc)
				}
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, params); rc != uint32(tpm2.TPMRCCPHash) {
					t.Fatalf("repeat PolicyDuplicationSelect rc=0x%03x, want TPM_RC_CPHASH", rc)
				}
				otherCC := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCGetRandom))
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, otherCC); rc != tpParam1(tpm2.TPMRCValue) {
					t.Fatalf("PolicyCommandCode after duplication select rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCValue))
				}
				if gotAfter := policyDigest(t, tr, ps); !bytes.Equal(gotAfter, want) {
					t.Fatalf("refusals changed digest to %x", gotAfter)
				}
				assertPolicyFlush(t, tr, ps)
			})

			t.Run(fmt.Sprintf("%s/wire/includeObject=%t", typ.name, include), func(t *testing.T) {
				ps := startPolicySession(t, tr, typ.typ)
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, params); rc != 0 {
					t.Fatalf("wire PolicyDuplicationSelect rc=0x%03x", rc)
				}
				if got := policyDigest(t, tr, ps); !bytes.Equal(got, want) {
					t.Fatalf("wire digest = %x, want %x", got, want)
				}
				assertPolicyFlush(t, tr, ps)
			})
		}
	}
}

func TestPolicyDuplicationSelectRefusalsAndUnion(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("policy-dup-refuse")))
	tr := s.Transport()
	obj, parent := dupPolicyName(0x31), dupPolicyName(0x42)
	good := dupPolicyParams(obj, parent, 1)
	zero := make([]byte, 32)

	inc3Value := uint32(tpm2.TPMRCValue) | 0x40 | (3 << 8)
	parentSize := uint32(tpm2.TPMRCSize) | 0x40 | (2 << 8)
	cmdSize := uint32(tpm2.TPMRCCommandSize)
	bad := []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"empty", nil, cmdSize},
		{"truncated length", []byte{0}, cmdSize},
		{"truncated object", append(binary.BigEndian.AppendUint16(nil, 4), 1, 2), cmdSize},
		{"truncated include", good[:len(good)-1], cmdSize},
		{"oversize object", dupPolicyParams(make([]byte, 67), parent, 1), tpParam1(tpm2.TPMRCSize)},
		{"oversize parent", dupPolicyParams(obj, make([]byte, 67), 1), parentSize},
		{"invalid include", dupPolicyParams(obj, parent, 2), inc3Value},
		{"trailing byte", append(append([]byte(nil), good...), 0), uint32(tpm2.TPMRCSize)},
	}
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	for _, tc := range bad {
		if got := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, tc.params); got != tc.want {
			t.Fatalf("%s: rc=0x%03x, want 0x%03x", tc.name, got, tc.want)
		}
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
			t.Fatalf("%s changed digest to %x", tc.name, got)
		}
	}
	assertPolicyFlush(t, tr, ps)

	cp := bytes.Repeat([]byte{0x61}, 32)
	unchanged := func(t *testing.T, ps tpm2.TPMHandle, want []byte, what string, rc uint32, wantRC uint32) {
		t.Helper()
		if rc != wantRC {
			t.Fatalf("%s rc=0x%03x, want 0x%03x", what, rc, wantRC)
		}
		if got := policyDigest(t, tr, ps); !bytes.Equal(got, want) {
			t.Fatalf("%s changed digest to %x", what, got)
		}
	}

	t.Run("cpHash union", func(t *testing.T) {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		defer assertPolicyFlush(t, tr, ps)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCpHash, ps, dupPolicyB2(cp)); rc != 0 {
			t.Fatalf("setup PolicyCpHash rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps)
		rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good)
		unchanged(t, ps, before, "PolicyDuplicationSelect with cpHash", rc, uint32(tpm2.TPMRCCPHash))
	})

	t.Run("nameHash union trial", func(t *testing.T) {
		ps := startPolicySession(t, tr, tpm2.TPMSETrial)
		defer assertPolicyFlush(t, tr, ps)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, dupPolicyB2(cp)); rc != 0 {
			t.Fatalf("setup PolicyNameHash rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps)
		rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good)
		unchanged(t, ps, before, "PolicyDuplicationSelect with nameHash", rc, uint32(tpm2.TPMRCCPHash))
	})

	t.Run("template union", func(t *testing.T) {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		defer assertPolicyFlush(t, tr, ps)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, dupPolicyB2(cp)); rc != 0 {
			t.Fatalf("setup PolicyTemplate rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps)
		rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good)
		unchanged(t, ps, before, "PolicyDuplicationSelect with templateHash", rc, uint32(tpm2.TPMRCCPHash))
	})

	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		t.Run("command code "+typ.name, func(t *testing.T) {
			ps := startPolicySession(t, tr, typ.typ)
			defer assertPolicyFlush(t, tr, ps)
			cc := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCGetRandom))
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, cc); rc != 0 {
				t.Fatalf("setup PolicyCommandCode rc=0x%03x", rc)
			}
			before := policyDigest(t, tr, ps)
			rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good)
			unchanged(t, ps, before, "PolicyDuplicationSelect with command code", rc, uint32(tpm2.TPMRCCommandCode))
		})
	}

	t.Run("union before command priority", func(t *testing.T) {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		defer assertPolicyFlush(t, tr, ps)
		cc := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCGetRandom))
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCommandCode, ps, cc); rc != 0 {
			t.Fatalf("setup PolicyCommandCode rc=0x%03x", rc)
		}
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyCpHash, ps, dupPolicyB2(cp)); rc != 0 {
			t.Fatalf("setup PolicyCpHash rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps)
		rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good)
		unchanged(t, ps, before, "PolicyDuplicationSelect with cpHash and command code", rc, uint32(tpm2.TPMRCCPHash))
	})

	t.Run("parameter errors outrank union state", func(t *testing.T) {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		defer assertPolicyFlush(t, tr, ps)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, good); rc != 0 {
			t.Fatalf("setup PolicyDuplicationSelect rc=0x%03x", rc)
		}
		before := policyDigest(t, tr, ps)
		rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyDuplicationSelect, ps, dupPolicyParams(obj, parent, 2))
		unchanged(t, ps, before, "PolicyDuplicationSelect with invalid include after success", rc, inc3Value)
	})
}
