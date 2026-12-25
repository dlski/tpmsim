package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/google/go-tpm/tpm2"
)

// parameterEndProbe sends every frame with one extra parameter byte first.
// The device must refuse it without a visible change, then run the original.
// Frames must use passwords or bare policy sessions, whose authorization does
// not cover the parameters.
type parameterEndProbe struct {
	t    *testing.T
	s    *tpmsim.TPM
	seen map[tpm2.TPMCC]bool
}

func (p *parameterEndProbe) state() inspect.Snapshot {
	p.t.Helper()
	snap, err := p.s.Snapshot()
	if err != nil {
		p.t.Fatal(err)
	}
	snap.Observation = inspect.Observation{} // the refusal itself is traced
	return snap
}

func (p *parameterEndProbe) Send(cmd []byte) ([]byte, error) {
	p.t.Helper()
	cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:]))
	long := append(bytes.Clone(cmd), 0)
	binary.BigEndian.PutUint32(long[2:], uint32(len(long)))
	before := p.state()
	rsp, err := p.s.Transport().Send(long)
	if err != nil {
		p.t.Fatal(err)
	}
	if len(rsp) != 10 {
		p.t.Fatalf("command %#x with a trailing byte: got %d response bytes", uint32(cc), len(rsp))
	}
	want := tpm2.TPMRCSize
	if rc := binary.BigEndian.Uint32(rsp[6:]); rc != uint32(want) {
		p.t.Errorf("command %#x with a trailing byte: rc=%#x, %d bytes, want %#x", uint32(cc), rc, len(rsp), uint32(want))
	}
	if !reflect.DeepEqual(before, p.state()) {
		p.t.Errorf("command %#x changed state before refusing a trailing byte", uint32(cc))
	}
	rsp, err = p.s.Transport().Send(cmd)
	if err == nil && len(rsp) >= 10 && binary.BigEndian.Uint32(rsp[6:]) == 0 {
		p.seen[cc] = true
	}
	return rsp, err
}

// call sends a raw frame with empty authorizations and returns the response
// after its header.
func (p *parameterEndProbe) call(cc tpm2.TPMCC, handles, auths []tpm2.TPMHandle, params ...[]byte) []byte {
	p.t.Helper()
	tag := tpm2.TPMSTNoSessions
	var body []byte
	for _, h := range handles {
		body = binary.BigEndian.AppendUint32(body, uint32(h))
	}
	if len(auths) != 0 {
		tag = tpm2.TPMSTSessions
		body = binary.BigEndian.AppendUint32(body, uint32(9*len(auths)))
		for _, h := range auths {
			body = binary.BigEndian.AppendUint32(body, uint32(h))
			body = append(body, 0, 0, 1, 0, 0) // no nonce, continueSession, no HMAC
		}
	}
	body = append(body, bytes.Join(params, nil)...)
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tag))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(10+len(body)))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	rsp, err := p.Send(append(cmd, body...))
	if err != nil {
		p.t.Fatal(err)
	}
	if len(rsp) < 10 {
		p.t.Fatalf("command %#x: truncated response (%d bytes)", uint32(cc), len(rsp))
	}
	if rc := binary.BigEndian.Uint32(rsp[6:]); rc != 0 {
		p.t.Fatalf("command %#x: rc=%#x", uint32(cc), rc)
	}
	return rsp[10:]
}

func parameterEndDecryptTemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	pub := signTemplate(alg)
	pub.ObjectAttributes.SignEncrypt = false
	pub.ObjectAttributes.Decrypt = true
	if alg == tpm2.TPMAlgRSA {
		pub.Parameters = tpm2.NewTPMUPublicParms(alg, &tpm2.TPMSRSAParms{KeyBits: 2048})
	} else {
		pub.Parameters = tpm2.NewTPMUPublicParms(alg, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256})
	}
	return pub
}

// Every advertised command must finish decoding before its first state
// change. A new command fails here until it has a successful exchange below.
func TestEveryCommandRefusesTrailingParameter(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s, err := tpmsim.NewBuilder().WithMLKEM().WithMLDSA().WithDigestCommands().WithPolicyExtensions().Trace(8).With(
		tpmsim.WithSeed([]byte("parameter end")),
		tpmsim.WithClock(func() time.Time { return now }),
		tpmsim.WithMaxObjects(32), tpmsim.WithMaxSessions(48),
	).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := &parameterEndProbe{t: t, s: s, seen: make(map[tpm2.TPMCC]bool)}

	p.discoveryAndClock()
	parent := p.objectsAndCredentials()
	p.asymmetric()
	p.hashAndSequences(parent)
	signer := p.signingAndAttestation()
	selection := p.pcrs()
	p.nvStorage(signer)
	p.policyAssertions(parent.Name, selection)
	p.contextsAndPersistence(signer, parent.Handle)
	// Clearing hierarchies invalidates the objects and sessions used above.
	p.hierarchiesAndPowerCycle()
	p.checkCoverage()
}

type probeHandles = []tpm2.TPMHandle

func probeU16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func probeU32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func (p *parameterEndProbe) must(err error) {
	p.t.Helper()
	if err != nil {
		p.t.Fatal(err)
	}
}

// Use the device directly for setup. Only requests sent through p count for coverage.
func (p *parameterEndProbe) policySession() tpm2.TPMHandle {
	p.t.Helper()
	h, _ := signedStartSession(p.t, p.s.Transport(), tpm2.TPMSEPolicy)
	return h
}

func (p *parameterEndProbe) commandPolicy(cc tpm2.TPMCC) (tpm2.TPMHandle, []byte) {
	p.t.Helper()
	h := p.policySession()
	p.call(tpm2.TPMCCPolicyCommandCode, probeHandles{h}, nil, probeU32(uint32(cc)))
	return h, policyDigest(p.t, p.s.Transport(), h)
}

func (p *parameterEndProbe) discoveryAndClock() {
	owner := tpm2.TPMRHOwner
	pw := probeHandles{tpm2.TPMRSPW}
	sha := probeU16(uint16(tpm2.TPMAlgSHA256))
	null := probeU16(uint16(tpm2.TPMAlgNull))

	p.call(tpm2.TPMCCSelfTest, nil, nil, []byte{1})
	p.call(tpm2.TPMCCIncrementalSelfTest, nil, nil, probeU32(1), sha)
	p.call(tpm2.TPMCCGetTestResult, nil, nil)
	p.call(tpm2.TPMCCGetRandom, nil, nil, probeU16(8))
	p.call(tpm2.TPMCCStirRandom, nil, nil, signedB2([]byte("more")))
	p.call(tpm2.TPMCCReadClock, nil, nil)
	p.call(tpm2.TPMCCClockSet, probeHandles{owner}, pw, make([]byte, 6), probeU16(1000))
	p.call(tpm2.TPMCCClockRateAdjust, probeHandles{owner}, pw, []byte{0})
	p.call(tpm2.TPMCCECCParameters, nil, nil, probeU16(uint16(tpm2.TPMECCNistP256)))
	p.call(tpm2.TPMCCTestParms, nil, nil, probeU16(uint16(tpm2.TPMAlgKeyedHash)), null)
}

func (p *parameterEndProbe) objectsAndCredentials() tpm2.NamedHandle {
	t := p.t
	raw := p.s.Transport()
	owner := tpm2.TPMRHOwner
	pw := probeHandles{tpm2.TPMRSPW}
	twoPW := probeHandles{tpm2.TPMRSPW, tpm2.TPMRSPW}
	null := probeU16(uint16(tpm2.TPMAlgNull))
	empty := []byte{0, 0}
	zero := make([]byte, sha256.Size)

	ecc := createPrimary(t, p, owner, tpm2.ECCSRKTemplate)
	rsa := createPrimary(t, p, owner, tpm2.RSASRKTemplate)
	parent := tpm2.NamedHandle{Handle: ecc.ObjectHandle, Name: ecc.Name}
	_, dupPolicy := p.commandPolicy(tpm2.TPMCCDuplicate)
	created, child := mobilityCreateAndLoadChild(t, p, parent.Handle, parent.Name, dupPolicy, nil)
	p.call(tpm2.TPMCCReadPublic, probeHandles{child.ObjectHandle}, nil)
	dupSession, _ := p.commandPolicy(tpm2.TPMCCDuplicate)
	p.call(tpm2.TPMCCDuplicate, probeHandles{child.ObjectHandle, rsa.ObjectHandle}, probeHandles{dupSession}, empty, null)
	dup, err := mobilityRunDuplicate(t, raw, child.ObjectHandle, child.Name, rsa.ObjectHandle, rsa.Name,
		tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, tpm2.TPM2BData{})
	p.must(err)
	_, err = mobilityRunImport(t, p, rsa.ObjectHandle, rsa.Name, mustMobilityPub(t, created.OutPublic),
		dup.Duplicate.Buffer, dup.OutSymSeed.Buffer, tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, nil)
	p.must(err)
	p.call(tpm2.TPMCCObjectChangeAuth, probeHandles{child.ObjectHandle, parent.Handle}, pw, signedB2([]byte("new")))
	sealed := keyedHashCreateLoaded(t, p, parent, keyedHashSealedTemplate(), nil, []byte("sealed"))
	p.call(tpm2.TPMCCUnseal, probeHandles{sealed.ObjectHandle}, pw)
	made, err := (tpm2.MakeCredential{Handle: parent.Handle, Credential: tpm2.TPM2BDigest{Buffer: zero[:16]},
		ObjectName: child.Name}).Execute(p)
	p.must(err)
	p.call(tpm2.TPMCCActivateCredential, probeHandles{child.ObjectHandle, parent.Handle}, twoPW,
		signedB2(made.CredentialBlob.Buffer), signedB2(made.Secret.Buffer))
	return parent
}

// ECDH_KeyGen and Encapsulate both return two TPM2Bs. Feed the second
// back to the paired command with its length prefix intact.
func secondProbeTPM2B(t *testing.T, data []byte) []byte {
	t.Helper()
	if len(data) < 2 {
		t.Fatal("missing first TPM2B")
	}
	second := 2 + int(binary.BigEndian.Uint16(data))
	if second+2 > len(data) || second+2+int(binary.BigEndian.Uint16(data[second:])) != len(data) {
		t.Fatal("expected exactly two TPM2Bs")
	}
	return data[second:]
}

func (p *parameterEndProbe) asymmetric() {
	t := p.t
	raw := p.s.Transport()
	owner := tpm2.TPMRHOwner
	pw := probeHandles{tpm2.TPMRSPW}
	sha := probeU16(uint16(tpm2.TPMAlgSHA256))
	empty := []byte{0, 0}

	rsaKey := createPrimary(t, raw, owner, parameterEndDecryptTemplate(tpm2.TPMAlgRSA)).ObjectHandle
	oaep := append(probeU16(uint16(tpm2.TPMAlgOAEP)), sha...)
	cipher := p.call(tpm2.TPMCCRSAEncrypt, probeHandles{rsaKey}, nil, signedB2([]byte("m")), oaep, empty)
	p.call(tpm2.TPMCCRSADecrypt, probeHandles{rsaKey}, pw, cipher, oaep, empty)
	eccKey := createPrimary(t, raw, owner, parameterEndDecryptTemplate(tpm2.TPMAlgECC)).ObjectHandle
	points := p.call(tpm2.TPMCCECDHKeyGen, probeHandles{eccKey}, nil)
	pubPoint := secondProbeTPM2B(t, points)
	p.call(tpm2.TPMCCECDHZGen, probeHandles{eccKey}, pw, pubPoint)
	kem, err := (tpm2.CreatePrimary{PrimaryHandle: owner, InPublic: mlkem768.Template().TPM2B()}).Execute(raw)
	p.must(err)
	kemOut := p.call(mlkem768.CCEncapsulate, probeHandles{kem.ObjectHandle}, nil)
	p.call(mlkem768.CCDecapsulate, probeHandles{kem.ObjectHandle}, pw, secondProbeTPM2B(t, kemOut))
}

func (p *parameterEndProbe) hashAndSequences(parent tpm2.NamedHandle) {
	t := p.t
	raw := p.s.Transport()
	owner := tpm2.TPMRHOwner
	pw := probeHandles{tpm2.TPMRSPW}
	twoPW := probeHandles{tpm2.TPMRSPW, tpm2.TPMRSPW}
	sha := probeU16(uint16(tpm2.TPMAlgSHA256))
	null := probeU16(uint16(tpm2.TPMAlgNull))
	empty := []byte{0, 0}
	zero := make([]byte, sha256.Size)

	p.call(tpm2.TPMCCHash, nil, nil, signedB2([]byte("m")), sha, probeU32(uint32(owner)))
	hmacKey := keyedHashCreateLoaded(t, raw, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, false), nil, zero).ObjectHandle
	p.call(tpm2.TPMCCHMAC, probeHandles{hmacKey}, pw, signedB2([]byte("m")), null)
	p.call(tpm2.TPMCCHMACStart, probeHandles{hmacKey}, pw, empty, null)
	sequence := func(alg []byte) tpm2.TPMHandle {
		t.Helper()
		rsp := p.call(tpm2.TPMCCHashSequenceStart, nil, nil, empty, alg)
		if len(rsp) != 4 {
			t.Fatalf("HashSequenceStart: expected a handle, got %d bytes", len(rsp))
		}
		return tpm2.TPMHandle(binary.BigEndian.Uint32(rsp))
	}
	seq := sequence(sha)
	p.call(tpm2.TPMCCSequenceUpdate, probeHandles{seq}, pw, signedB2([]byte("m")))
	completed := p.call(tpm2.TPMCCSequenceComplete, probeHandles{seq}, pw, empty, probeU32(uint32(owner)))
	// Snapshots omit the running hash. Verify that only the successful update counted.
	sum := sha256.Sum256([]byte("m"))
	if len(completed) < 4 || !bytes.HasPrefix(completed[4:], signedB2(sum[:])) {
		t.Fatal("unexpected hash after SequenceUpdate retry")
	}
	p.call(tpm2.TPMCCEventSequenceComplete, probeHandles{16, sequence(null)}, twoPW, empty)
}

func (p *parameterEndProbe) signingAndAttestation() tpm2.TPMHandle {
	t := p.t
	raw := p.s.Transport()
	owner := tpm2.TPMRHOwner
	endorse := tpm2.TPMRHEndorsement
	pw := probeHandles{tpm2.TPMRSPW}
	twoPW := probeHandles{tpm2.TPMRSPW, tpm2.TPMRSPW}
	null := probeU16(uint16(tpm2.TPMAlgNull))
	empty := []byte{0, 0}
	zero := make([]byte, sha256.Size)

	signer := createPrimary(t, raw, endorse, signTemplate(tpm2.TPMAlgECC))
	key := tpm2.NamedHandle{Handle: signer.ObjectHandle, Name: signer.Name}
	p.call(tpm2.TPMCCCertify, probeHandles{key.Handle, key.Handle}, twoPW, empty, null)
	_, err := (tpm2.CertifyCreation{SignHandle: key, ObjectHandle: key, CreationHash: signer.CreationHash,
		InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, CreationTicket: signer.CreationTicket}).Execute(p)
	p.must(err)
	p.call(tpm2.TPMCCQuote, probeHandles{key.Handle}, pw, empty, null, probeU32(0))
	p.call(tpm2.TPMCCGetTime, probeHandles{endorse, key.Handle}, twoPW, empty, null)
	p.call(tpm2.TPMCCGetCommandAuditDigest, probeHandles{endorse, key.Handle}, twoPW, empty, null)
	audit := newAuditTestSession(t, raw, tpm2.TPMASession{ContinueSession: true, Audit: true})
	_, err = (tpm2.ReadClock{}).Execute(raw, audit)
	p.must(err)
	p.call(tpm2.TPMCCGetSessionAuditDigest, probeHandles{endorse, key.Handle, audit.handle}, twoPW, empty, null)
	sig, err := digest.Sign(p, key, nil, zero, nil)
	p.must(err)
	_, err = digest.Verify(p, key, zero, *sig)
	p.must(err)
	_, err = (tpm2.Sign{KeyHandle: key, Digest: tpm2.TPM2BDigest{Buffer: zero},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull}}).Execute(p)
	p.must(err)
	p.call(tpm2.TPMCCSetCommandCodeAuditStatus, probeHandles{owner}, pw, null, probeU32(0), probeU32(0))
	return key.Handle
}

func (p *parameterEndProbe) pcrs() []byte {
	platform := tpm2.TPMRHPlatform
	pw := probeHandles{tpm2.TPMRSPW}
	sha := probeU16(uint16(tpm2.TPMAlgSHA256))
	zero := make([]byte, sha256.Size)

	p.call(tpm2.TPMCCPCRExtend, probeHandles{16}, pw, probeU32(1), sha, zero)
	p.call(tpm2.TPMCCPCREvent, probeHandles{16}, pw, signedB2([]byte("event")))
	selection := append(append(probeU32(1), sha...), 3, 1, 0, 0)
	p.call(tpm2.TPMCCPCRRead, nil, nil, selection)
	p.call(tpm2.TPMCCPCRSetAuthPolicy, probeHandles{platform}, pw, []byte{0, 0}, probeU16(uint16(tpm2.TPMAlgNull)), probeU32(20))
	p.call(tpm2.TPMCCPCRSetAuthValue, probeHandles{20}, pw, signedB2([]byte("group")))
	p.call(tpm2.TPMCCPCRReset, probeHandles{16}, pw)
	// Allocation takes effect at the next reset.
	p.call(tpm2.TPMCCPCRAllocate, probeHandles{platform}, pw, append(probeU32(1), sha...), []byte{3, 0xff, 0xff, 0xff})
	return selection
}

func (p *parameterEndProbe) nvStorage(signer tpm2.TPMHandle) {
	t := p.t
	raw := p.s.Transport()
	owner := tpm2.TPMRHOwner
	platform := tpm2.TPMRHPlatform
	pw := probeHandles{tpm2.TPMRSPW}
	twoPW := probeHandles{tpm2.TPMRSPW, tpm2.TPMRSPW}
	null := probeU16(uint16(tpm2.TPMAlgNull))
	empty := []byte{0, 0}
	zero := make([]byte, sha256.Size)

	define := func(idx, auth tpm2.TPMHandle, attrs tpm2.TPMANV, authPolicy []byte, size int) tpm2.TPMHandle {
		t.Helper()
		_, err := (tpm2.NVDefineSpace{AuthHandle: auth, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, Attributes: attrs,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: authPolicy}, DataSize: uint16(size),
		})}).Execute(p)
		p.must(err)
		return idx
	}
	ownerNV := tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, NoDA: true}
	lockable := ownerNV
	lockable.ReadSTClear, lockable.WriteSTClear = true, true
	data := define(0x01500001, owner, lockable, nil, 8)
	p.call(tpm2.TPMCCNVReadPublic, probeHandles{data}, nil)
	p.call(tpm2.TPMCCNVWrite, probeHandles{owner, data}, pw, signedB2(zero[:8]), probeU16(0))
	p.call(tpm2.TPMCCNVRead, probeHandles{owner, data}, pw, probeU16(8), probeU16(0))
	p.call(tpm2.TPMCCNVCertify, probeHandles{signer, owner, data}, twoPW, empty, null, probeU16(8), probeU16(0))
	trial, _ := signedStartSession(t, raw, tpm2.TPMSETrial)
	p.call(tpm2.TPMCCPolicyNV, probeHandles{owner, data, trial}, pw, signedB2(zero[:8]), probeU16(0), probeU16(uint16(tpm2.TPMEOEq)))
	p.call(tpm2.TPMCCPolicyAuthorizeNV, probeHandles{owner, data, trial}, pw)
	p.call(tpm2.TPMCCNVWriteLock, probeHandles{owner, data}, pw)
	p.call(tpm2.TPMCCNVReadLock, probeHandles{owner, data}, pw)
	p.call(tpm2.TPMCCNVGlobalWriteLock, probeHandles{owner}, pw)
	p.call(tpm2.TPMCCNVUndefineSpace, probeHandles{owner, data}, pw)

	counter, bits, extend := ownerNV, ownerNV, ownerNV
	counter.NT, bits.NT, extend.NT = tpm2.TPMNTCounter, tpm2.TPMNTBits, tpm2.TPMNTExtend
	counterIndex := define(0x01500002, owner, counter, nil, 8)
	p.call(tpm2.TPMCCNVIncrement, probeHandles{owner, counterIndex}, pw)
	bitsIndex := define(0x01500003, owner, bits, nil, 8)
	p.call(tpm2.TPMCCNVSetBits, probeHandles{owner, bitsIndex}, pw, zero[:8])
	extendIndex := define(0x01500004, owner, extend, nil, 32)
	p.call(tpm2.TPMCCNVExtend, probeHandles{owner, extendIndex}, pw, signedB2([]byte("x")))

	session, authPolicy := p.commandPolicy(tpm2.TPMCCNVChangeAuth)
	changeable := ownerNV
	changeable.AuthRead = true
	index := define(0x01500005, owner, changeable, authPolicy, 8)
	p.call(tpm2.TPMCCNVChangeAuth, probeHandles{index}, probeHandles{session}, signedB2([]byte("new")))
	session, authPolicy = p.commandPolicy(tpm2.TPMCCNVUndefineSpaceSpecial)
	special := define(0x01400001, platform, tpm2.TPMANV{PPWrite: true, PPRead: true, PlatformCreate: true, PolicyDelete: true, NoDA: true}, authPolicy, 8)
	p.call(tpm2.TPMCCNVUndefineSpaceSpecial, probeHandles{special, platform}, probeHandles{session, tpm2.TPMRSPW})
}

func (p *parameterEndProbe) policyAssertions(parent tpm2.TPM2BName, selection []byte) {
	t := p.t
	owner := tpm2.TPMRHOwner
	endorse := tpm2.TPMRHEndorsement
	pw := probeHandles{tpm2.TPMRSPW}
	empty := []byte{0, 0}
	zero := make([]byte, sha256.Size)

	// Each conflicting restriction gets its own session.
	p.call(tpm2.TPMCCPolicyPCR, probeHandles{p.policySession()}, nil, empty, selection)
	p.must(policy.Capability(p, p.policySession(), tpm2.TPMCapTPMProperties, uint32(tpm2.TPMPTManufacturer), 4, tpm2.TPMEOEq, []byte("SIMU")))
	p.must(policy.Parameters(p, p.policySession(), zero))
	p.call(tpm2.TPMCCPolicyLocality, probeHandles{p.policySession()}, nil, []byte{1})
	p.call(tpm2.TPMCCPolicyCounterTimer, probeHandles{p.policySession()}, nil, empty, probeU16(0), probeU16(uint16(tpm2.TPMEOEq)))
	p.call(tpm2.TPMCCPolicyPhysicalPresence, probeHandles{p.policySession()}, nil)
	p.call(tpm2.TPMCCPolicyCpHash, probeHandles{p.policySession()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyNameHash, probeHandles{p.policySession()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyTemplate, probeHandles{p.policySession()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyDuplicationSelect, probeHandles{p.policySession()}, nil, empty, signedB2(parent.Buffer), []byte{0})
	p.call(tpm2.TPMCCPolicyAuthValue, probeHandles{p.policySession()}, nil)
	p.call(tpm2.TPMCCPolicyPassword, probeHandles{p.policySession()}, nil)
	p.call(tpm2.TPMCCPolicyNvWritten, probeHandles{p.policySession()}, nil, []byte{1})
	p.call(tpm2.TPMCCPolicyOR, probeHandles{p.policySession()}, nil, probeU32(2), signedB2(zero), signedB2(zero))
	p.call(tpm2.TPMCCPolicySecret, probeHandles{endorse, p.policySession()}, pw, empty, empty, empty, probeU32(0))
	ps := p.policySession()
	p.call(tpm2.TPMCCPolicyGetDigest, probeHandles{ps}, nil)
	p.call(tpm2.TPMCCPolicyRestart, probeHandles{ps}, nil)
	priv := extGenECC(t)
	external := extLoadPublic(t, p, extECCPublic(&priv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs()), owner)
	expiration := int32(-60)
	signed, err := signedPolicySignedCall(t, p, external, p.policySession(), nil, nil, nil, expiration,
		extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nil, nil, nil, expiration)))
	p.must(err)
	p.call(tpm2.TPMCCPolicyTicket, probeHandles{p.policySession()}, nil, signedTicketParams(signed.Timeout.Buffer, nil, nil, external.Name.Buffer,
		signed.PolicyTicket.Tag, signed.PolicyTicket.Hierarchy, signed.PolicyTicket.Digest.Buffer))
	approved := sha256.Sum256(zero)
	verified, err := (tpm2.VerifySignature{KeyHandle: external.ObjectHandle, Digest: tpm2.TPM2BDigest{Buffer: approved[:]},
		Signature: extSign(t, priv, tpm2.TPMAlgECDSA, approved[:])}).Execute(p)
	p.must(err)
	p.call(tpm2.TPMCCPolicyAuthorize, probeHandles{p.policySession()}, nil, extPolicyAuthorizeParams(zero, nil, external.Name.Buffer,
		verified.Validation.Tag, verified.Validation.Hierarchy, verified.Validation.Digest.Buffer))
}

func (p *parameterEndProbe) contextsAndPersistence(signer, parent tpm2.TPMHandle) {
	t := p.t
	owner := tpm2.TPMRHOwner
	pw := probeHandles{tpm2.TPMRSPW}

	saved, err := (tpm2.ContextSave{SaveHandle: signer}).Execute(p)
	p.must(err)
	loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(p)
	p.must(err)
	p.call(tpm2.TPMCCFlushContext, nil, nil, probeU32(uint32(loaded.LoadedHandle)))
	p.call(tpm2.TPMCCEvictControl, probeHandles{owner, parent}, pw, probeU32(0x81000001))
	started, _ := signedStartSession(t, p, tpm2.TPMSEHMAC)
	p.call(tpm2.TPMCCFlushContext, nil, nil, probeU32(uint32(started)))
}

func (p *parameterEndProbe) hierarchiesAndPowerCycle() {
	owner := tpm2.TPMRHOwner
	platform := tpm2.TPMRHPlatform
	lockout := tpm2.TPMRHLockout
	pw := probeHandles{tpm2.TPMRSPW}
	null := probeU16(uint16(tpm2.TPMAlgNull))
	empty := []byte{0, 0}

	p.call(tpm2.TPMCCDictionaryAttackLockReset, probeHandles{lockout}, pw)
	p.call(tpm2.TPMCCDictionaryAttackParameters, probeHandles{lockout}, pw, probeU32(32), probeU32(600), probeU32(600))
	p.call(tpm2.TPMCCSetPrimaryPolicy, probeHandles{owner}, pw, empty, null)
	p.call(tpm2.TPMCCHierarchyControl, probeHandles{platform}, pw, probeU32(uint32(owner)), []byte{0})
	p.call(tpm2.TPMCCHierarchyControl, probeHandles{platform}, pw, probeU32(uint32(owner)), []byte{1})
	p.call(tpm2.TPMCCHierarchyChanegAuth, probeHandles{owner}, pw, signedB2([]byte("owner")))
	p.call(tpm2.TPMCCClearControl, probeHandles{platform}, pw, []byte{0})
	p.call(tpm2.TPMCCClear, probeHandles{lockout}, pw)
	p.call(tpm2.TPMCCShutdown, nil, nil, probeU16(uint16(tpm2.TPMSUClear)))
	p.call(tpm2.TPMCCStartup, nil, nil, probeU16(uint16(tpm2.TPMSUClear)))
}

func (p *parameterEndProbe) checkCoverage() {
	rsp, err := (tpm2.GetCapability{Capability: tpm2.TPMCapCommands, PropertyCount: 256}).Execute(p)
	p.must(err)
	list, err := rsp.CapabilityData.Data.Command()
	p.must(err)
	if rsp.MoreData || len(list.CommandAttributes) != 104 {
		p.t.Fatalf("command list: more=%t count=%d, want all 104", rsp.MoreData, len(list.CommandAttributes))
	}
	for _, attr := range list.CommandAttributes {
		cc := tpm2.TPMCC(attr.CommandIndex)
		if attr.V {
			cc |= 1 << 29
		}
		if !p.seen[cc] {
			p.t.Errorf("command %#x has no successful exchange in this test", uint32(cc))
		}
	}
}
