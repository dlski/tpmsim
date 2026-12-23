package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// assertPolicyHash computes the TCG policy extension for one assertion.
func assertPolicyHash(state []byte, cc tpm2.TPMCC, body []byte) []byte {
	h := sha256.New()
	h.Write(state)
	var code [4]byte
	binary.BigEndian.PutUint32(code[:], uint32(cc))
	h.Write(code[:])
	h.Write(body)
	return h.Sum(nil)
}

func assertPolicyB2(data []byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
	return append(p, data...)
}

func assertPolicyCPHashRC(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle, cp []byte) uint32 {
	t.Helper()
	_, err := (tpm2.PolicyCPHash{
		PolicySession: ps,
		CPHashA:       tpm2.TPM2BDigest{Buffer: cp},
	}).Execute(tr)
	return policyRawRC(err)
}

func assertPolicyNVWrittenRC(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle, written bool) uint32 {
	t.Helper()
	_, err := (tpm2.PolicyNVWritten{
		PolicySession: ps,
		WrittenSet:    written,
	}).Execute(tr)
	return policyRawRC(err)
}

func assertPolicyAuthValueRC(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
	t.Helper()
	_, err := (tpm2.PolicyAuthValue{PolicySession: ps}).Execute(tr)
	return policyRawRC(err)
}

func assertPolicyFlush(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) {
	t.Helper()
	if _, err := (tpm2.FlushContext{FlushHandle: ps}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(0x%x): %v", uint32(ps), err)
	}
}

func TestPolicyAssertionsDigest(t *testing.T) {
	cp := bytes.Repeat([]byte{0x11}, 32)
	nh := bytes.Repeat([]byte{0x22}, 32)
	th := bytes.Repeat([]byte{0x33}, 32)
	ops := []struct {
		name string
		cc   tpm2.TPMCC
		body []byte
		run  func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32
	}{
		{
			name: "cpHash", cc: tpm2.TPMCCPolicyCpHash, body: cp,
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return assertPolicyCPHashRC(t, tr, ps, cp)
			},
		},
		{
			name: "authValue", cc: tpm2.TPMCCPolicyAuthValue,
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return assertPolicyAuthValueRC(t, tr, ps)
			},
		},
		{
			// PolicyPassword extends with TPM_CC_PolicyAuthValue, not its own CC.
			name: "password", cc: tpm2.TPMCCPolicyAuthValue,
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return rawPolicyRC(t, tr, tpm2.TPMCCPolicyPassword, ps, nil)
			},
		},
		{
			name: "locality", cc: tpm2.TPMCCPolicyLocality, body: []byte{0x01},
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x01})
			},
		},
		{
			name: "nameHash", cc: tpm2.TPMCCPolicyNameHash, body: nh,
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh))
			},
		},
		{
			name: "template", cc: tpm2.TPMCCPolicyTemplate, body: th,
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th))
			},
		},
		{
			name: "nvWrittenYes", cc: tpm2.TPMCCPolicyNvWritten, body: []byte{1},
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return assertPolicyNVWrittenRC(t, tr, ps, true)
			},
		},
		{
			name: "nvWrittenNo", cc: tpm2.TPMCCPolicyNvWritten, body: []byte{0},
			run: func(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle) uint32 {
				return assertPolicyNVWrittenRC(t, tr, ps, false)
			},
		},
	}
	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		for _, op := range ops {
			t.Run(typ.name+"/"+op.name, func(t *testing.T) {
				s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-digest-"+typ.name+"-"+op.name)))
				tr := s.Transport()
				ps := startPolicySession(t, tr, typ.typ)
				if got := op.run(t, tr, ps); got != 0 {
					t.Fatalf("Policy command rc=0x%03x", got)
				}
				want := assertPolicyHash(make([]byte, 32), op.cc, op.body)
				if got := policyDigest(t, tr, ps); !bytes.Equal(got, want) {
					t.Fatalf("digest = %x, want %x", got, want)
				}
			})
		}
	}
}

func TestPolicyAssertionsRepeatAndConflict(t *testing.T) {
	cp1 := bytes.Repeat([]byte{0x41}, 32)
	cp2 := bytes.Repeat([]byte{0x42}, 32)
	nh1 := bytes.Repeat([]byte{0x51}, 32)
	nh2 := bytes.Repeat([]byte{0x52}, 32)
	th1 := bytes.Repeat([]byte{0x61}, 32)
	th2 := bytes.Repeat([]byte{0x62}, 32)

	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		t.Run(typ.name+"/cpHash", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-cphash-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != 0 {
				t.Fatalf("first PolicyCpHash rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != 0 {
				t.Fatalf("repeat PolicyCpHash rc=0x%03x, want success", rc)
			}
			d2 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyCpHash, cp1); !bytes.Equal(d2, want) {
				t.Fatalf("repeat digest = %x, want %x", d2, want)
			}
			if rc := assertPolicyCPHashRC(t, tr, ps, cp2); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("different cpHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1[:31]); rc != tpParam1(tpm2.TPMRCSize) {
				t.Fatalf("short cpHash rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCSize))
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d2) {
				t.Fatalf("conflict changed digest to %x", got)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("nameHash with cpHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("template with cpHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d2) {
				t.Fatalf("union conflicts changed digest to %x", got)
			}
		})

		t.Run(typ.name+"/nameHash", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-namehash-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1[:31])); rc != tpParam1(tpm2.TPMRCSize) {
				t.Fatalf("short nameHash rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCSize))
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1)); rc != 0 {
				t.Fatalf("PolicyNameHash rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyNameHash, nh1); !bytes.Equal(d1, want) {
				t.Fatalf("nameHash digest = %x, want %x", d1, want)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("repeat nameHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh2)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("second nameHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("cpHash with nameHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			// Template checks the union conflict before its digest size.
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1[:31])); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("template with nameHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d1) {
				t.Fatalf("conflicts changed digest to %x", got)
			}
		})

		t.Run(typ.name+"/template", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-template-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1[:31])); rc != tpParam1(tpm2.TPMRCSize) {
				t.Fatalf("short templateHash rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCSize))
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1)); rc != 0 {
				t.Fatalf("PolicyTemplate rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1)); rc != 0 {
				t.Fatalf("repeat template rc=0x%03x, want success", rc)
			}
			d2 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyTemplate, th1); !bytes.Equal(d2, want) {
				t.Fatalf("repeat template digest = %x, want %x", d2, want)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th2)); rc != tpParam1(tpm2.TPMRCValue) {
				t.Fatalf("different template rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCValue))
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d2) {
				t.Fatalf("template conflict changed digest to %x", got)
			}
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("cpHash with template rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("nameHash with template rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
			assertPolicyFlush(t, tr, ps)

			ps = startPolicySession(t, tr, typ.typ)
			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != 0 {
				t.Fatalf("setup cpHash rc=0x%03x", rc)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1)); rc != uint32(tpm2.TPMRCCPHash) {
				t.Fatalf("template with cpHash rc=0x%03x, want TPM_RC_CPHASH", rc)
			}
		})

		t.Run(typ.name+"/locality", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-locality-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0}); rc != tpParam1(tpm2.TPMRCRange) {
				t.Fatalf("zero locality rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCRange))
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x03}); rc != 0 {
				t.Fatalf("PolicyLocality(0x03) rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyLocality, []byte{0x03}); !bytes.Equal(d1, want) {
				t.Fatalf("locality digest = %x, want %x", d1, want)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x01}); rc != 0 {
				t.Fatalf("PolicyLocality(0x01) rc=0x%03x", rc)
			}
			d2 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyLocality, []byte{0x01}); !bytes.Equal(d2, want) {
				t.Fatalf("intersected locality digest = %x, want input byte formula %x", d2, want)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x02}); rc != tpParam1(tpm2.TPMRCRange) {
				t.Fatalf("disabled locality rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCRange))
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x20}); rc != tpParam1(tpm2.TPMRCRange) {
				t.Fatalf("mixed locality type rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCRange))
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d2) {
				t.Fatalf("locality refusals changed digest to %x", got)
			}
			assertPolicyFlush(t, tr, ps)

			ps = startPolicySession(t, tr, typ.typ)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x20}); rc != 0 {
				t.Fatalf("extended PolicyLocality rc=0x%03x", rc)
			}
			d3 := policyDigest(t, tr, ps)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x20}); rc != 0 {
				t.Fatalf("repeat extended PolicyLocality rc=0x%03x", rc)
			}
			if want := assertPolicyHash(d3, tpm2.TPMCCPolicyLocality, []byte{0x20}); !bytes.Equal(policyDigest(t, tr, ps), want) {
				t.Fatalf("repeat extended locality digest mismatch")
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x40}); rc != tpParam1(tpm2.TPMRCRange) {
				t.Fatalf("different extended locality rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCRange))
			}
		})

		t.Run(typ.name+"/nvWritten", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-nvwritten-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := assertPolicyNVWrittenRC(t, tr, ps, true); rc != 0 {
				t.Fatalf("PolicyNvWritten(YES) rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyNvWritten, []byte{1}); !bytes.Equal(d1, want) {
				t.Fatalf("nvWritten digest = %x, want %x", d1, want)
			}
			if rc := assertPolicyNVWrittenRC(t, tr, ps, true); rc != 0 {
				t.Fatalf("repeat PolicyNvWritten(YES) rc=0x%03x", rc)
			}
			d2 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyNvWritten, []byte{1}); !bytes.Equal(d2, want) {
				t.Fatalf("repeat nvWritten digest = %x, want %x", d2, want)
			}
			if rc := assertPolicyNVWrittenRC(t, tr, ps, false); rc != tpParam1(tpm2.TPMRCValue) {
				t.Fatalf("conflicting PolicyNvWritten rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCValue))
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNvWritten, ps, []byte{2}); rc != tpParam1(tpm2.TPMRCValue) {
				t.Fatalf("invalid writtenSet rc=0x%03x, want 0x%03x", rc, tpParam1(tpm2.TPMRCValue))
			}
			if got := policyDigest(t, tr, ps); !bytes.Equal(got, d2) {
				t.Fatalf("nvWritten refusals changed digest to %x", got)
			}
		})

		t.Run(typ.name+"/authValueAndPassword", func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-authvalue-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			if rc := assertPolicyAuthValueRC(t, tr, ps); rc != 0 {
				t.Fatalf("PolicyAuthValue rc=0x%03x", rc)
			}
			d1 := policyDigest(t, tr, ps)
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPassword, ps, nil); rc != 0 {
				t.Fatalf("PolicyPassword rc=0x%03x", rc)
			}
			d2 := policyDigest(t, tr, ps)
			if want := assertPolicyHash(d1, tpm2.TPMCCPolicyAuthValue, nil); !bytes.Equal(d2, want) {
				t.Fatalf("password after authValue digest = %x, want %x", d2, want)
			}
			if rc := assertPolicyAuthValueRC(t, tr, ps); rc != 0 {
				t.Fatalf("repeat PolicyAuthValue rc=0x%03x", rc)
			}
			if want := assertPolicyHash(d2, tpm2.TPMCCPolicyAuthValue, nil); !bytes.Equal(policyDigest(t, tr, ps), want) {
				t.Fatalf("authValue after password digest mismatch")
			}
		})
	}
}

func TestPolicyAssertionsTrialAndRestart(t *testing.T) {
	cp1 := bytes.Repeat([]byte{0x71}, 32)
	cp2 := bytes.Repeat([]byte{0x72}, 32)
	nh1 := bytes.Repeat([]byte{0x73}, 32)
	nh2 := bytes.Repeat([]byte{0x74}, 32)
	th1 := bytes.Repeat([]byte{0x75}, 32)
	th2 := bytes.Repeat([]byte{0x76}, 32)
	zero := make([]byte, 32)

	for _, typ := range []struct {
		name string
		typ  tpm2.TPMSE
	}{{"real", tpm2.TPMSEPolicy}, {"trial", tpm2.TPMSETrial}} {
		t.Run(typ.name, func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-restart-"+typ.name)))
			tr := s.Transport()
			ps := startPolicySession(t, tr, typ.typ)
			restart := func() {
				t.Helper()
				if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); rc != 0 {
					t.Fatalf("PolicyRestart rc=0x%03x", rc)
				}
				if got := policyDigest(t, tr, ps); !bytes.Equal(got, zero) {
					t.Fatalf("PolicyRestart digest = %x, want zero", got)
				}
			}

			if rc := assertPolicyCPHashRC(t, tr, ps, cp1); rc != 0 {
				t.Fatalf("setup cpHash rc=0x%03x", rc)
			}
			restart()
			if rc := assertPolicyCPHashRC(t, tr, ps, cp2); rc != 0 {
				t.Fatalf("cpHash after restart rc=0x%03x", rc)
			}
			restart()

			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh1)); rc != 0 {
				t.Fatalf("setup nameHash rc=0x%03x", rc)
			}
			restart()
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyNameHash, ps, assertPolicyB2(nh2)); rc != 0 {
				t.Fatalf("nameHash after restart rc=0x%03x", rc)
			}
			restart()

			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th1)); rc != 0 {
				t.Fatalf("setup template rc=0x%03x", rc)
			}
			restart()
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(th2)); rc != 0 {
				t.Fatalf("template after restart rc=0x%03x", rc)
			}
			restart()

			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x20}); rc != 0 {
				t.Fatalf("setup extended locality rc=0x%03x", rc)
			}
			restart()
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x01}); rc != 0 {
				t.Fatalf("normal locality after restart rc=0x%03x", rc)
			}
			restart()

			if rc := assertPolicyNVWrittenRC(t, tr, ps, true); rc != 0 {
				t.Fatalf("setup nvWritten rc=0x%03x", rc)
			}
			restart()
			if rc := assertPolicyNVWrittenRC(t, tr, ps, false); rc != 0 {
				t.Fatalf("nvWritten after restart rc=0x%03x", rc)
			}
			restart()

			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyPassword, ps, nil); rc != 0 {
				t.Fatalf("password after restart rc=0x%03x", rc)
			}
			if want := assertPolicyHash(zero, tpm2.TPMCCPolicyAuthValue, nil); !bytes.Equal(policyDigest(t, tr, ps), want) {
				t.Fatalf("post-restart password digest mismatch")
			}
		})
	}
}

func TestPolicyAssertionsRuntimeChecks(t *testing.T) {
	t.Run("locality", func(t *testing.T) {
		s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-runtime-locality")))
		tr := s.Transport()
		allowed := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyLocality, []byte{0x01})
		key := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(allowed, true))
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x01}); rc != 0 {
			t.Fatalf("PolicyLocality(locality 0) rc=0x%03x", rc)
		}
		if err := policySign(tr, key, newRawPolicySession(ps, true, nil)); err != nil {
			t.Fatalf("Sign at allowed locality: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		assertPolicyFlush(t, tr, ps)

		denied := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyLocality, []byte{0x02})
		key = createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(denied, true))
		ps = startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyLocality, ps, []byte{0x02}); rc != 0 {
			t.Fatalf("PolicyLocality(locality 1) rc=0x%03x", rc)
		}
		err := policySign(tr, key, newRawPolicySession(ps, true, nil))
		wantPolicyRC(t, "Sign at disallowed locality", err, uint32(tpm2.TPMRCLocality))
	})

	t.Run("template", func(t *testing.T) {
		s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-runtime-template")))
		tr := s.Transport()
		child := signTemplate(tpm2.TPMAlgECC)
		childHash := sha256.Sum256(tpm2.Marshal(child))
		wrongHash := sha256.Sum256(bytes.Repeat([]byte{0x99}, 32))

		parentTmpl := tpm2.RSASRKTemplate
		parentTmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyTemplate, wrongHash[:])}
		parentTmpl.ObjectAttributes.NoDA = true
		parent := createPrimary(t, tr, tpm2.TPMRHOwner, parentTmpl)
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(wrongHash[:])); rc != 0 {
			t.Fatalf("PolicyTemplate(wrong) rc=0x%03x", rc)
		}
		_, err := (tpm2.Create{
			ParentHandle: tpm2.AuthHandle{Handle: parent.ObjectHandle, Name: parent.Name, Auth: newRawPolicySession(ps, true, nil)},
			InPublic:     tpm2.New2B(child),
		}).Execute(tr)
		wantPolicyRC(t, "Create with mismatched template assertion", err, 0x99d)
		assertPolicyFlush(t, tr, ps)

		parentTmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyTemplate, childHash[:])}
		parent = createPrimary(t, tr, tpm2.TPMRHOwner, parentTmpl)
		ps = startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyTemplate, ps, assertPolicyB2(childHash[:])); rc != 0 {
			t.Fatalf("PolicyTemplate(child) rc=0x%03x", rc)
		}
		if _, err := (tpm2.Create{
			ParentHandle: tpm2.AuthHandle{Handle: parent.ObjectHandle, Name: parent.Name, Auth: newRawPolicySession(ps, true, nil)},
			InPublic:     tpm2.New2B(child),
		}).Execute(tr); err != nil {
			t.Fatalf("Create with matching template assertion: rc=0x%03x (%v)", policyRawRC(err), err)
		}
	})

	t.Run("nvWritten", func(t *testing.T) {
		s := openBasicPlatform(t, tpmsim.WithSeed([]byte("assert-runtime-nvwritten")))
		tr := s.Transport()
		policy := assertPolicyHash(make([]byte, 32), tpm2.TPMCCPolicyNvWritten, []byte{1})
		index := tpm2.TPMHandle(0x015000a0)
		pub := tpm2.TPMSNVPublic{
			NVIndex:    tpm2.TPMIRHNVIndex(index),
			NameAlg:    tpm2.TPMAlgSHA256,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
			DataSize:   4,
			Attributes: tpm2.TPMANV{AuthWrite: true, AuthRead: true, PolicyWrite: true, PolicyRead: true},
		}
		if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
			t.Fatalf("NVDefineSpace: %v", err)
		}
		public, err := (tpm2.NVReadPublic{NVIndex: index}).Execute(tr)
		if err != nil {
			t.Fatalf("NVReadPublic: %v", err)
		}
		named := tpm2.NamedHandle{Handle: index, Name: public.NVName}

		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := assertPolicyNVWrittenRC(t, tr, ps, true); rc != 0 {
			t.Fatalf("PolicyNvWritten(YES) rc=0x%03x", rc)
		}
		_, err = (tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: newRawPolicySession(ps, true, nil)},
			NVIndex:    named,
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte("x")},
		}).Execute(tr)
		wantPolicyRC(t, "NVWrite before WRITTEN matches policy", err, 0x99d)
		assertPolicyFlush(t, tr, ps)

		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    named,
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte("x")},
		}).Execute(tr); err != nil {
			t.Fatalf("password NVWrite: %v", err)
		}
		public, err = (tpm2.NVReadPublic{NVIndex: index}).Execute(tr)
		if err != nil {
			t.Fatalf("NVReadPublic after write: %v", err)
		}
		named = tpm2.NamedHandle{Handle: index, Name: public.NVName}
		ps = startPolicySession(t, tr, tpm2.TPMSEPolicy)
		if rc := assertPolicyNVWrittenRC(t, tr, ps, true); rc != 0 {
			t.Fatalf("PolicyNvWritten(YES) after write rc=0x%03x", rc)
		}
		read, err := (tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: newRawPolicySession(ps, true, nil)},
			NVIndex:    named,
			Size:       4,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("NVRead with satisfied nvWritten assertion: rc=0x%03x (%v)", policyRawRC(err), err)
		}
		if string(read.Data.Buffer) != "x\x00\x00\x00" {
			t.Fatalf("NVRead data = %x", read.Data.Buffer)
		}
	})
}
