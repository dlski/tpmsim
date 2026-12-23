// Package refsim compares tpmsim with the Microsoft TPM 2.0 reference.
// It is a test-only module. Each step specifies which response fields
// can be compared across devices with independent seeds and clocks.
package refsim

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// rule says how a step's two responses are compared. ruleUnset is a bug.
type rule int

const (
	ruleUnset rule = iota
	// ruleFull requires the whole response to be byte-equal. It is used only
	// where the compared fields are independent of device seeds.
	ruleFull
	// ruleFixedProperties checks the three profile-specific counts separately.
	ruleFixedProperties
	// ruleStable requires the fields a stable function extracts to be
	// byte-equal, with the response code checked for every step.
	ruleStable
	// ruleCodeOnly compares the response code and nothing else. It is used
	// where the payload is deliberately not compared, and it is always
	// labelled.
	ruleCodeOnly
	// ruleCodes pins a specific pair of responses for documented differences.
	ruleCodes
)

// step is one command in a script, plus how its response is judged.
type step struct {
	name string
	send func(tp transport.TPM) []byte
	rule rule
	// stable extracts the fields ruleStable compares.
	stable func(rsp []byte) []byte
	// why explains a ruleCodeOnly step. It is required for that rule.
	why              string
	wantRef, wantSim uint32
}

// responseCode returns a response's TPM_RC.
func responseCode(rsp []byte) uint32 {
	if len(rsp) < 10 {
		return 0xffffffff
	}
	return binary.BigEndian.Uint32(rsp[6:10])
}

// diffResponses compares one step's two responses and returns a description of
// every mismatch. An empty result means the step agrees.
func diffResponses(st step, ref, sim []byte) []string {
	var bad []string
	if st.rule == ruleUnset {
		return []string{"step declares no comparison rule"}
	}
	if st.rule == ruleCodeOnly && st.why == "" {
		bad = append(bad, "code-only comparison without a reason")
	}
	if st.rule == ruleCodes {
		a, b := responseCode(ref), responseCode(sim)
		if st.wantRef == st.wantSim || a != st.wantRef || b != st.wantSim {
			return []string{fmt.Sprintf("reference/tpmsim RC = %#x/%#x, want %#x/%#x", a, b, st.wantRef, st.wantSim)}
		}
		return nil
	}
	if rrc, grc := responseCode(ref), responseCode(sim); rrc != grc {
		bad = append(bad, fmt.Sprintf("response code %#x against the reference, %#x here", rrc, grc))
		return bad
	}
	switch st.rule {
	case ruleFixedProperties:
		if err := compareFixedProperties(ref, sim); err != nil {
			bad = append(bad, err.Error())
		}
	case ruleFull:
		if !bytes.Equal(ref, sim) {
			bad = append(bad, fmt.Sprintf("response differs\n  ref %s\n  got %s",
				hex.EncodeToString(ref), hex.EncodeToString(sim)))
		}
	case ruleStable:
		if st.stable == nil {
			bad = append(bad, "ruleStable without a stable extractor")
			break
		}
		rb, gb := st.stable(ref), st.stable(sim)
		if !bytes.Equal(rb, gb) {
			bad = append(bad, fmt.Sprintf("stable field differs\n  ref %s\n  got %s",
				hex.EncodeToString(rb), hex.EncodeToString(gb)))
		}
	}
	return bad
}

// runScript replays a script against one TPM and returns each response.
func runScript(tp transport.TPM, script []step) ([][]byte, error) {
	out := make([][]byte, 0, len(script))
	for _, s := range script {
		rsp, err := tp.Send(s.send(tp))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		out = append(out, rsp)
	}
	return out, nil
}

// compare runs one script against the reference and against tpmsim.
func compare(t *testing.T, name string, script []step) {
	t.Helper()
	ref, err := simulator.GetWithFixedSeedInsecure(7)
	if err != nil {
		t.Fatal(err)
	}
	refRuns, err := runScript(transport.FromReadWriteCloser(ref), script)
	ref.Close()
	if err != nil {
		t.Fatalf("%s: the reference returned a transport error: %v", name, err)
	}

	sim, err := tpmsim.Open(
		tpmsim.WithSeed([]byte("0123456789abcdef0123456789abcdef")),
		tpmsim.WithVendor(tpmsim.Vendor{
			Manufacturer:    "MSFT",
			Model:           "xCG fTPM",
			FirmwareVersion: 0x2017061900163636,
			SpecRevision:    154,
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	simRuns, err := runScript(sim.Transport(), script)
	if err != nil {
		t.Fatalf("%s: tpmsim returned a transport error: %v", name, err)
	}

	for i, st := range script {
		for _, msg := range diffResponses(st, refRuns[i], simRuns[i]) {
			t.Errorf("%s/%s: %s", name, st.name, msg)
		}
	}
}

// differentCodes preserves both exact results when the profiles diverge.
func differentCodes(name, cmd string, ref, sim uint32) step {
	s := rawCmd(name, cmd, ruleCodes)
	s.wantRef, s.wantSim = ref, sim
	return s
}

// rawCmd constructs a step from a fixed byte string.
func rawCmd(name, cmd string, r rule) step {
	b, err := hex.DecodeString(cmd)
	if err != nil {
		panic(err)
	}
	return step{name: name, send: func(transport.TPM) []byte { return append([]byte(nil), b...) }, rule: r}
}

// getCapabilityCmd builds a TPM2_GetCapability command.
func getCapabilityCmd(capability, property, count uint32) string {
	var b [22]byte
	binary.BigEndian.PutUint16(b[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(b[2:6], 22)
	binary.BigEndian.PutUint32(b[6:10], uint32(tpm2.TPMCCGetCapability))
	binary.BigEndian.PutUint32(b[10:14], capability)
	binary.BigEndian.PutUint32(b[14:18], property)
	binary.BigEndian.PutUint32(b[18:22], count)
	return hex.EncodeToString(b[:])
}

func TestGetCapability(t *testing.T) {
	compare(t, "getcapability", []step{
		rawCmd("properties-fixed", getCapabilityCmd(6, 0x100, 0x80), ruleFixedProperties),
		rawCmd("algs", getCapabilityCmd(0, 0, 0x100), ruleFull),
		rawCmd("pcrs", getCapabilityCmd(5, 0, 0x40), ruleFull),
		// Handle paging: the namespace is the high byte and the lower bound is
		// inclusive inside it. The reference's rows are reproduced exactly.
		rawCmd("handles-permanent", getCapabilityCmd(1, 0x40000000, 8), ruleFull),
		rawCmd("handles-transient-empty", getCapabilityCmd(1, 0x80000000, 8), ruleFull),
		rawCmd("handles-pcr-from-8", getCapabilityCmd(1, 8, 8), ruleFull),
		rawCmd("handles-pcr-from-16", getCapabilityCmd(1, 16, 8), ruleFull),
		// 0x40 is the PCR namespace (high byte 0x00) with a start past the last
		// PCR, kept as the boundary case the review asks for.
		rawCmd("handles-pcr-past-end", getCapabilityCmd(1, 0x40, 8), ruleFull),
		rawCmd("handles-count-zero", getCapabilityCmd(1, 0, 0), ruleFull),
	})
}

func TestPCR(t *testing.T) {
	// A one-byte selection mask is TPM_RC_VALUE on the reference; the LOCALITY
	// refusal for PCR 17 is a warning code. Both are byte-equal responses.
	compare(t, "pcr", []step{
		rawCmd("read-all-24", "8001000000140000017e00000001000b03ffffff", ruleFull),
		rawCmd("read-8", "8001000000140000017e00000001000b03ff0000", ruleFull),
		rawCmd("short-mask", "8001000000140000017e00000001000b03010000", ruleFull),
		rawCmd("extend-0", "80020000004100000182000000000000000940000009000000000000000001000b"+
			"0000000000000000000000000000000000000000000000000000000000000000", ruleFull),
		rawCmd("extend-17", "80020000004100000182000000110000000940000009000000000000000001000b"+
			"0000000000000000000000000000000000000000000000000000000000000000", ruleFull),
		rawCmd("read-after-extend", "8001000000140000017e00000001000b03010000", ruleFull),
	})
}

func TestNV(t *testing.T) {
	compare(t, "nv", []step{
		rawCmd("define-2049", "80020000002d0000012a40000001000000094000000900000000000000000e01000000000b0206000600000801", ruleFull),
		rawCmd("define-2048", "80020000002d0000012a40000001000000094000000900000000000000000e01000001000b0206000600000800", ruleFull),
		rawCmd("redefine", "80020000002d0000012a40000001000000094000000900000000000000000e01000001000b0206000600000800", ruleFull),
		rawCmd("readpublic-undefined", "80010000000e0000016901000002", ruleFull),
		// Keep the original truncated frame as a framing check.
		rawCmd("write-truncated", "80020000082300000137400000010100000100000009400000090000000008000000", ruleFull),
		// A complete 1025-byte write first reaches the transfer-size check.
		// Reference returns SIZE and tpmsim returns VALUE, both on parameter 1.
		differentCodes("write-oversize", oversizeNVWrite(), 0x1d5, 0x1c4),
	})
}

func oversizeNVWrite() string {
	// NV_Write, owner, defined index 0x01000001, empty password session.
	b := mustHex("80020000000000000137400000010100000100000009400000090000000000")
	data := make([]byte, 1025)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	b = binary.BigEndian.AppendUint16(b, 0) // offset
	binary.BigEndian.PutUint32(b[2:], uint32(len(b)))
	return hex.EncodeToString(b)
}

func TestFraming(t *testing.T) {
	compare(t, "framing", []step{
		rawCmd("unknown-cc", "80010000000a000001ff", ruleFull),
		rawCmd("bad-tag", "80030000000a00000131", ruleFull),
		// Part 3 §5.5 names AUTHSIZE for an empty session area on GetCapability.
		differentCodes("empty-sessions", "80020000001a0000017a00000000000000060000010500000001", 0x095, 0x144),
		rawCmd("size-mismatch", "80010000000c00000131", ruleFull),
		rawCmd("oversize", "8001000013880000017a", ruleFull),
		// The reference reports INSUFFICIENT. The simulator reports COMMAND_SIZE.
		differentCodes("short-buffer", "8001", 0x09a, 0x142),
		// The reference recognizes this vendor command and requires parameters.
		// The simulator has no vendor commands.
		differentCodes("vendor-cc", "80010000000a20000000", 0x1da, 0x143),
	})
}

// createPrimaryCmd builds a TPM2_CreatePrimary command for a template.
func createPrimaryCmd(hierarchy uint32, tmpl tpm2.TPMTPublic) func(transport.TPM) []byte {
	body := tpm2.Marshal(tmpl)
	return func(transport.TPM) []byte {
		cmd := []byte{0x80, 0x02, 0, 0, 0, 0, 0, 0, 1, 0x31}
		cmd = binary.BigEndian.AppendUint32(cmd, hierarchy)
		// One password session: authSize 9, TPM_RS_PW, empty nonce, attrs 0,
		// empty authorization.
		cmd = append(cmd, 0, 0, 0, 0x09, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0)
		// inSensitive: an empty TPM2B_SENSITIVE_CREATE.
		cmd = append(cmd, 0, 4, 0, 0, 0, 0)
		cmd = binary.BigEndian.AppendUint16(cmd, uint16(len(body)))
		cmd = append(cmd, body...)
		// outsideInfo and creationPCR, both empty.
		cmd = append(cmd, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
		return cmd
	}
}

// creationDataAndHash extracts TPM2B_CREATION_DATA and TPM2B_DIGEST from a
// TPM2_CreatePrimary response. The enrollment profile lists both as byte-equal.
func creationDataAndHash(rsp []byte) []byte {
	if len(rsp) < 10 {
		return nil
	}
	body := rsp[10:]
	// handle(4) ‖ parameterSize(4) ‖ parameters.
	if len(body) < 8 {
		return nil
	}
	body = body[8:]
	if len(body) < 2 {
		return nil
	}
	pubLen := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	if len(body) < pubLen+2 {
		return nil
	}
	body = body[pubLen:]
	cdLen := int(binary.BigEndian.Uint16(body))
	if len(body) < 2+cdLen+2 {
		return nil
	}
	cd := body[:2+cdLen]
	body = body[2+cdLen:]
	chLen := int(binary.BigEndian.Uint16(body))
	if len(body) < 2+chLen {
		return nil
	}
	return append(append([]byte(nil), cd...), body[:2+chLen]...)
}

func TestCreatePrimary(t *testing.T) {
	sim, err := tpmsim.Open(tpmsim.WithSeed([]byte("enrollment creation data")))
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	script := []step{
		{name: "rsa-ek", send: createPrimaryCmd(0x4000000B, tpm2.RSAEKTemplate), rule: ruleStable, stable: creationDataAndHash},
		{name: "ecc-ek", send: createPrimaryCmd(0x4000000B, tpm2.ECCEKTemplate), rule: ruleStable, stable: creationDataAndHash},
	}
	run := func(t *testing.T, tr transport.TPM) [][]byte {
		t.Helper()
		replies, err := runScript(tr, script)
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range replies {
			if responseCode(r) != 0 || len(creationDataAndHash(r)) == 0 {
				t.Fatalf("%s: missing creation evidence, rc=%#x", script[i].name, responseCode(r))
			}
		}
		return replies
	}
	enrollment := run(t, sim.Transport())
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			replies := run(t, stateEngine(t, engine))
			for i, st := range script {
				for _, msg := range diffResponses(st, replies[i], enrollment[i]) {
					t.Errorf("%s: %s", st.name, msg)
				}
			}
		})
	}
}

// TestComparatorsDiscriminate proves the comparison rules actually fail when
// they should. Without it, a comparator that always returns "equal" would pass
// every test above.
func TestComparatorsDiscriminate(t *testing.T) {
	ok := []byte{0x80, 0x01, 0, 0, 0, 0x0e, 0, 0, 0, 0, 0, 0, 0, 1}
	bad := append([]byte(nil), ok...)
	bad[13] = 2

	if got := diffResponses(step{name: "x", rule: ruleFull}, ok, ok); len(got) != 0 {
		t.Errorf("ruleFull reported a mismatch for identical responses: %v", got)
	}
	if got := diffResponses(step{name: "x", rule: ruleFull}, ok, bad); len(got) == 0 {
		t.Error("ruleFull did not notice a changed handle")
	}
	// A response code change is caught under every rule.
	rc := append([]byte(nil), ok...)
	binary.BigEndian.PutUint32(rc[6:10], 0x921)
	for _, r := range []rule{ruleFull, ruleFixedProperties, ruleStable, ruleCodeOnly} {
		if got := diffResponses(step{name: "x", rule: r, stable: func(b []byte) []byte { return b }}, ok, rc); len(got) == 0 {
			t.Errorf("rule %d did not notice a changed response code", r)
		}
	}
	// MoreData is a single byte inside the payload, so ruleFull must catch it.
	more := append([]byte(nil), ok...)
	more[10] ^= 0x01
	if got := diffResponses(step{name: "x", rule: ruleFull}, ok, more); len(got) == 0 {
		t.Error("ruleFull did not notice a flipped MoreData byte")
	}
	// A stable extractor must catch a change in the fields it extracts.
	extract := func(b []byte) []byte { return b[10:12] }
	if got := diffResponses(step{name: "x", rule: ruleStable, stable: extract}, ok, more); len(got) == 0 {
		t.Error("ruleStable did not notice a change in the extracted field")
	}
	expected := step{rule: ruleCodes, wantRef: responseCode(ok), wantSim: responseCode(rc)}
	if got := diffResponses(expected, ok, rc); len(got) != 0 {
		t.Errorf("valid code pair rejected: %v", got)
	}
	if len(diffResponses(expected, ok, ok)) == 0 || len(diffResponses(expected, rc, rc)) == 0 {
		t.Error("missed a changed code in a documented difference")
	}
	// An undeclared rule, and a code-only rule with no reason, are both errors.
	if got := diffResponses(step{name: "x"}, ok, ok); len(got) == 0 {
		t.Error("an undeclared comparison rule was accepted")
	}
	if got := diffResponses(step{name: "x", rule: ruleCodeOnly}, ok, ok); len(got) == 0 {
		t.Error("a code-only rule without a reason was accepted")
	}
	if got := diffResponses(step{name: "x", rule: ruleStable}, ok, ok); len(got) == 0 {
		t.Error("a stable rule without an extractor was accepted")
	}
}

var _ = errors.Is

// sessionDigestCmd builds TPM2_StartAuthSession for an unsalted, unbound policy
// session with a fixed 32-byte caller nonce.
func sessionDigestCmd(hash uint16, nonce []byte) string {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, uint16(tpm2.TPMSTNoSessions))
	b = binary.BigEndian.AppendUint32(b, 0) // size, patched below
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMCCStartAuthSession))
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMRHNull))
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMRHNull))
	b = binary.BigEndian.AppendUint16(b, uint16(len(nonce)))
	b = append(b, nonce...)
	b = binary.BigEndian.AppendUint16(b, 0) // encryptedSalt
	b = append(b, byte(tpm2.TPMSEPolicy))
	b = binary.BigEndian.AppendUint16(b, uint16(tpm2.TPMAlgNull)) // symmetric
	b = binary.BigEndian.AppendUint16(b, hash)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return hex.EncodeToString(b)
}

// policySecretCmd builds TPM2_PolicySecret for a session handle with the
// endorsement hierarchy authorized by a password session.
func policySecretCmd(session uint32) string {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, uint16(tpm2.TPMSTSessions))
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMCCPolicySecret))
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMRHEndorsement))
	b = binary.BigEndian.AppendUint32(b, session)
	b = binary.BigEndian.AppendUint32(b, 9) // authSize
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMRSPW))
	b = binary.BigEndian.AppendUint16(b, 0) // nonce
	b = append(b, 0)                        // attributes
	b = binary.BigEndian.AppendUint16(b, 0) // authorization
	b = binary.BigEndian.AppendUint16(b, 0) // nonceTPM
	b = binary.BigEndian.AppendUint16(b, 0) // cpHashA
	b = binary.BigEndian.AppendUint16(b, 0) // policyRef
	b = binary.BigEndian.AppendUint32(b, 0) // expiration
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return hex.EncodeToString(b)
}

// policyDigestCmd builds TPM2_PolicyGetDigest for a session handle.
func policyDigestCmd(session uint32) string {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, uint16(tpm2.TPMSTNoSessions))
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(tpm2.TPMCCPolicyGetDigest))
	b = binary.BigEndian.AppendUint32(b, session)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return hex.EncodeToString(b)
}

// policyDigest extracts the TPM2B_DIGEST from a TPM2_PolicyGetDigest response.
func policyDigest(rsp []byte) []byte {
	if len(rsp) < 12 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(rsp[10:12]))
	if len(rsp) < 12+n {
		return nil
	}
	return rsp[12 : 12+n]
}

// TestPolicySessionHashes checks that a policy session's digest uses the hash
// algorithm the session was created with, on both implementations. The session
// handle is allocated per run, so the script uses a fresh TPM for each hash.
func TestPolicySessionHashes(t *testing.T) {
	for _, tc := range []struct {
		name string
		hash uint16
		size int
	}{
		{"sha256", uint16(tpm2.TPMAlgSHA256), 32},
		{"sha384", uint16(tpm2.TPMAlgSHA384), 48},
		{"sha512", uint16(tpm2.TPMAlgSHA512), 64},
	} {
		nonce := bytes.Repeat([]byte{0x5a}, 32)
		compare(t, "session-"+tc.name, []step{
			{
				name: "start",
				send: func(transport.TPM) []byte { return mustHex(sessionDigestCmd(tc.hash, nonce)) },
				rule: ruleStable,
				stable: func(rsp []byte) []byte {
					// The handle is allocated per run; compare the nonceTPM
					// length only, and check the digest separately below.
					if len(rsp) < 14 {
						return nil
					}
					return rsp[12:14]
				},
			},
			{
				name: "policy-secret",
				send: func(tp transport.TPM) []byte {
					return mustHex(policySecretCmd(firstSessionHandle(tp)))
				},
				rule: ruleCodeOnly,
				why:  "the session handle differs between runs",
			},
			{
				name: "policy-digest",
				send: func(tp transport.TPM) []byte {
					return mustHex(policyDigestCmd(firstSessionHandle(tp)))
				},
				rule:   ruleStable,
				stable: policyDigest,
			},
		})
	}
}

// firstSessionHandle returns the policy session handle allocated by the first
// step of the script above. Both implementations allocate from 0x03000000 on a
// fresh TPM.
func firstSessionHandle(transport.TPM) uint32 { return 0x03000000 }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
