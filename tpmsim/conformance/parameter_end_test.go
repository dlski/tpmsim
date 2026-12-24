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
	"github.com/google/go-tpm/tpm2"
)

// These handlers check the end themselves and answer COMMAND_SIZE. The rest
// answer SIZE. Keep the exceptions listed so that a new one is a decision.
var parameterEndCommandSize = map[tpm2.TPMCC]bool{
	tpm2.TPMCCStartAuthSession: true,
	tpm2.TPMCCCreate:           true,
	tpm2.TPMCCLoad:             true,
	tpm2.TPMCCLoadExternal:     true,
	tpm2.TPMCCUnseal:           true,
	tpm2.TPMCCPolicyAuthorize:  true,
	tpm2.TPMCCFlushContext:     true,
	tpm2.TPMCCEvictControl:     true,
}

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
	want := tpm2.TPMRCSize
	if parameterEndCommandSize[cc] {
		want = tpm2.TPMRCCommandSize
	}
	if rc := binary.BigEndian.Uint32(rsp[6:]); rc != uint32(want) || len(rsp) != 10 {
		p.t.Errorf("command %#x with a trailing byte: rc=%#x, %d bytes, want %#x", uint32(cc), rc, len(rsp), uint32(want))
	}
	if !reflect.DeepEqual(before, p.state()) {
		p.t.Errorf("command %#x changed state before refusing a trailing byte", uint32(cc))
	}
	rsp, err = p.s.Transport().Send(cmd)
	if err == nil && binary.BigEndian.Uint32(rsp[6:]) == 0 {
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
	s, err := tpmsim.NewBuilder().WithMLKEM().WithDigestCommands().Trace(8).With(
		tpmsim.WithSeed([]byte("parameter end")),
		tpmsim.WithClock(func() time.Time { return now }),
		tpmsim.WithMaxObjects(32), tpmsim.WithMaxSessions(48),
	).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw := s.Transport()
	p := &parameterEndProbe{t: t, s: s, seen: make(map[tpm2.TPMCC]bool)}

	type handles = []tpm2.TPMHandle
	const (
		pw       = tpm2.TPMRSPW
		owner    = tpm2.TPMRHOwner
		platform = tpm2.TPMRHPlatform
		lockout  = tpm2.TPMRHLockout
		endorse  = tpm2.TPMRHEndorsement
	)
	one, two := handles{pw}, handles{pw, pw}
	u16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	null, sha := u16(uint16(tpm2.TPMAlgNull)), u16(uint16(tpm2.TPMAlgSHA256))
	empty, zero := []byte{0, 0}, make([]byte, 32)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	policy := func() tpm2.TPMHandle {
		t.Helper()
		h, _ := signedStartSession(t, raw, tpm2.TPMSEPolicy)
		return h
	}
	commandPolicy := func(cc tpm2.TPMCC) (tpm2.TPMHandle, []byte) {
		t.Helper()
		h := policy()
		p.call(tpm2.TPMCCPolicyCommandCode, handles{h}, nil, u32(uint32(cc)))
		return h, policyDigest(t, raw, h)
	}

	// Discovery, tests and the clock.
	p.call(tpm2.TPMCCSelfTest, nil, nil, []byte{1})
	p.call(tpm2.TPMCCIncrementalSelfTest, nil, nil, u32(1), sha)
	p.call(tpm2.TPMCCGetTestResult, nil, nil)
	p.call(tpm2.TPMCCGetRandom, nil, nil, u16(8))
	p.call(tpm2.TPMCCStirRandom, nil, nil, signedB2([]byte("more")))
	p.call(tpm2.TPMCCReadClock, nil, nil)
	p.call(tpm2.TPMCCClockSet, handles{owner}, one, make([]byte, 6), u16(1000))
	p.call(tpm2.TPMCCClockRateAdjust, handles{owner}, one, []byte{0})
	p.call(tpm2.TPMCCECCParameters, nil, nil, u16(uint16(tpm2.TPMECCNistP256)))
	p.call(tpm2.TPMCCTestParms, nil, nil, u16(uint16(tpm2.TPMAlgKeyedHash)), null)

	// Objects.
	ecc := createPrimary(t, p, owner, tpm2.ECCSRKTemplate)
	rsa := createPrimary(t, p, owner, tpm2.RSASRKTemplate)
	parent := tpm2.NamedHandle{Handle: ecc.ObjectHandle, Name: ecc.Name}
	_, dupPolicy := commandPolicy(tpm2.TPMCCDuplicate)
	created, child := mobilityCreateAndLoadChild(t, p, parent.Handle, parent.Name, dupPolicy, nil)
	p.call(tpm2.TPMCCReadPublic, handles{child.ObjectHandle}, nil)
	dupSession, _ := commandPolicy(tpm2.TPMCCDuplicate)
	p.call(tpm2.TPMCCDuplicate, handles{child.ObjectHandle, rsa.ObjectHandle}, handles{dupSession}, empty, null)
	dup, err := mobilityRunDuplicate(t, raw, child.ObjectHandle, child.Name, rsa.ObjectHandle, rsa.Name,
		tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, tpm2.TPM2BData{})
	must(err)
	_, err = mobilityRunImport(t, p, rsa.ObjectHandle, rsa.Name, mustMobilityPub(t, created.OutPublic),
		dup.Duplicate.Buffer, dup.OutSymSeed.Buffer, tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}, nil)
	must(err)
	p.call(tpm2.TPMCCObjectChangeAuth, handles{child.ObjectHandle, parent.Handle}, one, signedB2([]byte("new")))
	sealed := keyedHashCreateLoaded(t, p, parent, keyedHashSealedTemplate(), nil, []byte("sealed"))
	p.call(tpm2.TPMCCUnseal, handles{sealed.ObjectHandle}, one)
	made, err := (tpm2.MakeCredential{Handle: parent.Handle, Credential: tpm2.TPM2BDigest{Buffer: zero[:16]},
		ObjectName: child.Name}).Execute(p)
	must(err)
	p.call(tpm2.TPMCCActivateCredential, handles{child.ObjectHandle, parent.Handle}, two,
		signedB2(made.CredentialBlob.Buffer), signedB2(made.Secret.Buffer))

	// Asymmetric primitives.
	rsaKey := createPrimary(t, raw, owner, parameterEndDecryptTemplate(tpm2.TPMAlgRSA)).ObjectHandle
	oaep := append(u16(uint16(tpm2.TPMAlgOAEP)), sha...)
	cipher := p.call(tpm2.TPMCCRSAEncrypt, handles{rsaKey}, nil, signedB2([]byte("m")), oaep, empty)
	p.call(tpm2.TPMCCRSADecrypt, handles{rsaKey}, one, cipher, oaep, empty)
	eccKey := createPrimary(t, raw, owner, parameterEndDecryptTemplate(tpm2.TPMAlgECC)).ObjectHandle
	points := p.call(tpm2.TPMCCECDHKeyGen, handles{eccKey}, nil)
	pubPoint := points[2+int(binary.BigEndian.Uint16(points)):]
	p.call(tpm2.TPMCCECDHZGen, handles{eccKey}, one, pubPoint)
	kem, err := (tpm2.CreatePrimary{PrimaryHandle: owner, InPublic: mlkem768.Template().TPM2B()}).Execute(raw)
	must(err)
	kemOut := p.call(mlkem768.CCEncapsulate, handles{kem.ObjectHandle}, nil)
	p.call(mlkem768.CCDecapsulate, handles{kem.ObjectHandle}, one, kemOut[2+int(binary.BigEndian.Uint16(kemOut)):])

	// Hashing and sequences.
	p.call(tpm2.TPMCCHash, nil, nil, signedB2([]byte("m")), sha, u32(uint32(owner)))
	hmacKey := keyedHashCreateLoaded(t, raw, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, false), nil, zero).ObjectHandle
	p.call(tpm2.TPMCCHMAC, handles{hmacKey}, one, signedB2([]byte("m")), null)
	p.call(tpm2.TPMCCHMACStart, handles{hmacKey}, one, empty, null)
	sequence := func(alg []byte) tpm2.TPMHandle {
		t.Helper()
		return tpm2.TPMHandle(binary.BigEndian.Uint32(p.call(tpm2.TPMCCHashSequenceStart, nil, nil, empty, alg)))
	}
	seq := sequence(sha)
	p.call(tpm2.TPMCCSequenceUpdate, handles{seq}, one, signedB2([]byte("m")))
	p.call(tpm2.TPMCCSequenceComplete, handles{seq}, one, empty, u32(uint32(owner)))
	p.call(tpm2.TPMCCEventSequenceComplete, handles{16, sequence(null)}, two, empty)

	// Signing and attestation.
	signer := createPrimary(t, raw, endorse, signTemplate(tpm2.TPMAlgECC))
	key := tpm2.NamedHandle{Handle: signer.ObjectHandle, Name: signer.Name}
	p.call(tpm2.TPMCCCertify, handles{key.Handle, key.Handle}, two, empty, null)
	_, err = (tpm2.CertifyCreation{SignHandle: key, ObjectHandle: key, CreationHash: signer.CreationHash,
		InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, CreationTicket: signer.CreationTicket}).Execute(p)
	must(err)
	p.call(tpm2.TPMCCQuote, handles{key.Handle}, one, empty, null, u32(0))
	p.call(tpm2.TPMCCGetTime, handles{endorse, key.Handle}, two, empty, null)
	p.call(tpm2.TPMCCGetCommandAuditDigest, handles{endorse, key.Handle}, two, empty, null)
	audit := newAuditTestSession(t, raw, tpm2.TPMASession{ContinueSession: true, Audit: true})
	_, err = (tpm2.ReadClock{}).Execute(raw, audit)
	must(err)
	p.call(tpm2.TPMCCGetSessionAuditDigest, handles{endorse, key.Handle, audit.handle}, two, empty, null)
	sig, err := digest.Sign(p, key, nil, zero, nil)
	must(err)
	_, err = digest.Verify(p, key, zero, *sig)
	must(err)
	_, err = (tpm2.Sign{KeyHandle: key, Digest: tpm2.TPM2BDigest{Buffer: zero},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull}}).Execute(p)
	must(err)
	p.call(tpm2.TPMCCSetCommandCodeAuditStatus, handles{owner}, one, null, u32(0), u32(0))

	// PCRs. The allocation takes effect at the next reset.
	p.call(tpm2.TPMCCPCRExtend, handles{16}, one, u32(1), sha, zero)
	p.call(tpm2.TPMCCPCREvent, handles{16}, one, signedB2([]byte("event")))
	selection := append(append(u32(1), sha...), 3, 1, 0, 0)
	p.call(tpm2.TPMCCPCRRead, nil, nil, selection)
	p.call(tpm2.TPMCCPCRReset, handles{16}, one)
	p.call(tpm2.TPMCCPCRAllocate, handles{platform}, one, append(u32(1), sha...), []byte{3, 0xff, 0xff, 0xff})

	// NV storage.
	define := func(idx, auth tpm2.TPMHandle, attrs tpm2.TPMANV, authPolicy []byte, size int) tpm2.TPMHandle {
		t.Helper()
		_, err := (tpm2.NVDefineSpace{AuthHandle: auth, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, Attributes: attrs,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: authPolicy}, DataSize: uint16(size),
		})}).Execute(p)
		must(err)
		return idx
	}
	ownerNV := tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, NoDA: true}
	with := func(change func(*tpm2.TPMANV)) tpm2.TPMANV { a := ownerNV; change(&a); return a }
	data := define(0x01500001, owner, with(func(a *tpm2.TPMANV) { a.ReadSTClear, a.WriteSTClear = true, true }), nil, 8)
	p.call(tpm2.TPMCCNVReadPublic, handles{data}, nil)
	p.call(tpm2.TPMCCNVWrite, handles{owner, data}, one, signedB2(zero[:8]), u16(0))
	p.call(tpm2.TPMCCNVRead, handles{owner, data}, one, u16(8), u16(0))
	p.call(tpm2.TPMCCNVCertify, handles{key.Handle, owner, data}, two, empty, null, u16(8), u16(0))
	trial, _ := signedStartSession(t, raw, tpm2.TPMSETrial)
	p.call(tpm2.TPMCCPolicyNV, handles{owner, data, trial}, one, signedB2(zero[:8]), u16(0), u16(uint16(tpm2.TPMEOEq)))
	p.call(tpm2.TPMCCPolicyAuthorizeNV, handles{owner, data, trial}, one)
	p.call(tpm2.TPMCCNVWriteLock, handles{owner, data}, one)
	p.call(tpm2.TPMCCNVReadLock, handles{owner, data}, one)
	p.call(tpm2.TPMCCNVGlobalWriteLock, handles{owner}, one)
	p.call(tpm2.TPMCCNVUndefineSpace, handles{owner, data}, one)
	p.call(tpm2.TPMCCNVIncrement, handles{owner, define(0x01500002, owner, with(func(a *tpm2.TPMANV) { a.NT = tpm2.TPMNTCounter }), nil, 8)}, one)
	p.call(tpm2.TPMCCNVSetBits, handles{owner, define(0x01500003, owner, with(func(a *tpm2.TPMANV) { a.NT = tpm2.TPMNTBits }), nil, 8)}, one, zero[:8])
	p.call(tpm2.TPMCCNVExtend, handles{owner, define(0x01500004, owner, with(func(a *tpm2.TPMANV) { a.NT = tpm2.TPMNTExtend }), nil, 32)}, one, signedB2([]byte("x")))
	session, authPolicy := commandPolicy(tpm2.TPMCCNVChangeAuth)
	p.call(tpm2.TPMCCNVChangeAuth, handles{define(0x01500005, owner, with(func(a *tpm2.TPMANV) { a.AuthRead = true }), authPolicy, 8)},
		handles{session}, signedB2([]byte("new")))
	session, authPolicy = commandPolicy(tpm2.TPMCCNVUndefineSpaceSpecial)
	special := define(0x01400001, platform, tpm2.TPMANV{PPWrite: true, PPRead: true, PlatformCreate: true, PolicyDelete: true, NoDA: true}, authPolicy, 8)
	p.call(tpm2.TPMCCNVUndefineSpaceSpecial, handles{special, platform}, handles{session, pw})

	// Policy assertions. Each conflicting restriction gets its own session.
	p.call(tpm2.TPMCCPolicyPCR, handles{policy()}, nil, empty, selection)
	p.call(tpm2.TPMCCPolicyLocality, handles{policy()}, nil, []byte{1})
	p.call(tpm2.TPMCCPolicyCounterTimer, handles{policy()}, nil, empty, u16(0), u16(uint16(tpm2.TPMEOEq)))
	p.call(tpm2.TPMCCPolicyPhysicalPresence, handles{policy()}, nil)
	p.call(tpm2.TPMCCPolicyCpHash, handles{policy()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyNameHash, handles{policy()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyTemplate, handles{policy()}, nil, signedB2(zero))
	p.call(tpm2.TPMCCPolicyDuplicationSelect, handles{policy()}, nil, empty, signedB2(parent.Name.Buffer), []byte{0})
	p.call(tpm2.TPMCCPolicyAuthValue, handles{policy()}, nil)
	p.call(tpm2.TPMCCPolicyPassword, handles{policy()}, nil)
	p.call(tpm2.TPMCCPolicyNvWritten, handles{policy()}, nil, []byte{1})
	p.call(tpm2.TPMCCPolicyOR, handles{policy()}, nil, u32(2), signedB2(zero), signedB2(zero))
	p.call(tpm2.TPMCCPolicySecret, handles{endorse, policy()}, one, empty, empty, empty, u32(0))
	ps := policy()
	p.call(tpm2.TPMCCPolicyGetDigest, handles{ps}, nil)
	p.call(tpm2.TPMCCPolicyRestart, handles{ps}, nil)
	priv := extGenECC(t)
	external := extLoadPublic(t, p, extECCPublic(&priv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs()), owner)
	expiration := int32(-60)
	signed, err := signedPolicySignedCall(t, p, external, policy(), nil, nil, nil, expiration,
		extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nil, nil, nil, expiration)))
	must(err)
	p.call(tpm2.TPMCCPolicyTicket, handles{policy()}, nil, signedTicketParams(signed.Timeout.Buffer, nil, nil, external.Name.Buffer,
		signed.PolicyTicket.Tag, signed.PolicyTicket.Hierarchy, signed.PolicyTicket.Digest.Buffer))
	approved := sha256.Sum256(zero)
	verified, err := (tpm2.VerifySignature{KeyHandle: external.ObjectHandle, Digest: tpm2.TPM2BDigest{Buffer: approved[:]},
		Signature: extSign(t, priv, tpm2.TPMAlgECDSA, approved[:])}).Execute(p)
	must(err)
	p.call(tpm2.TPMCCPolicyAuthorize, handles{policy()}, nil, extPolicyAuthorizeParams(zero, nil, external.Name.Buffer,
		verified.Validation.Tag, verified.Validation.Hierarchy, verified.Validation.Digest.Buffer))

	// Contexts and persistence.
	saved, err := (tpm2.ContextSave{SaveHandle: key.Handle}).Execute(p)
	must(err)
	loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(p)
	must(err)
	p.call(tpm2.TPMCCFlushContext, nil, nil, u32(uint32(loaded.LoadedHandle)))
	p.call(tpm2.TPMCCEvictControl, handles{owner, parent.Handle}, one, u32(0x81000001))
	started, _ := signedStartSession(t, p, tpm2.TPMSEHMAC)
	p.call(tpm2.TPMCCFlushContext, nil, nil, u32(uint32(started)))

	// Hierarchies, lockout and the power cycle change what later calls see.
	p.call(tpm2.TPMCCDictionaryAttackLockReset, handles{lockout}, one)
	p.call(tpm2.TPMCCDictionaryAttackParameters, handles{lockout}, one, u32(32), u32(600), u32(600))
	p.call(tpm2.TPMCCSetPrimaryPolicy, handles{owner}, one, empty, null)
	p.call(tpm2.TPMCCHierarchyControl, handles{platform}, one, u32(uint32(owner)), []byte{0})
	p.call(tpm2.TPMCCHierarchyControl, handles{platform}, one, u32(uint32(owner)), []byte{1})
	p.call(tpm2.TPMCCHierarchyChanegAuth, handles{owner}, one, signedB2([]byte("owner")))
	p.call(tpm2.TPMCCClearControl, handles{platform}, one, []byte{0})
	p.call(tpm2.TPMCCClear, handles{lockout}, one)
	p.call(tpm2.TPMCCShutdown, nil, nil, u16(uint16(tpm2.TPMSUClear)))
	p.call(tpm2.TPMCCStartup, nil, nil, u16(uint16(tpm2.TPMSUClear)))

	list := p.call(tpm2.TPMCCGetCapability, nil, nil, u32(uint32(tpm2.TPMCapCommands)), u32(0), u32(256))
	count := int(binary.BigEndian.Uint32(list[5:]))
	if list[0] != 0 || count != 100 {
		t.Fatalf("command list: more=%d count=%d, want all 100", list[0], count)
	}
	for i := range count {
		if cc := tpm2.TPMCC(binary.BigEndian.Uint32(list[9+4*i:]) & 0xffff); !p.seen[cc] {
			t.Errorf("command %#x has no successful exchange in this test", uint32(cc))
		}
	}
}
