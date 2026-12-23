package refsim

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func commandAuditSetParams(alg tpm2.TPMAlgID, set, clear []tpm2.TPMCC) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(alg))
	out = binary.BigEndian.AppendUint32(out, uint32(len(set)))
	for _, cc := range set {
		out = binary.BigEndian.AppendUint32(out, uint32(cc))
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(clear)))
	for _, cc := range clear {
		out = binary.BigEndian.AppendUint32(out, uint32(cc))
	}
	return out
}

func commandAuditGetParams(qual []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(qual)))
	out = append(out, qual...)
	return append(out, tpm2.Marshal(tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull})...)
}

func commandAuditHandleName(h tpm2.TPMHandle) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(h))
}

func commandAuditSet(t *testing.T, tr transport.TPM, auth tpm2.TPMHandle, alg tpm2.TPMAlgID, set, clear []tpm2.TPMCC) (uint32, []byte, []byte) {
	t.Helper()
	params := commandAuditSetParams(alg, set, clear)
	rc, body := sendPasswordCommand(t, tr, tpm2.TPMCCSetCommandCodeAuditStatus, auth, params)
	return rc, body, params
}

func commandAuditRun(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, params []byte) []byte {
	t.Helper()
	rc, body := sendFrame(t, tr, commandFrame(tpm2.TPMSTNoSessions, cc, params))
	if rc != 0 {
		t.Fatalf("%#x: rc=0x%x body=%x", cc, rc, body)
	}
	return body
}

func commandAuditCapabilityCodes(t *testing.T, tr transport.TPM) []tpm2.TPMCC {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapAuditCommands,
		Property:      0,
		PropertyCount: 64,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(AUDIT_COMMANDS): %v", err)
	}
	list, err := rsp.CapabilityData.Data.AuditCommands()
	if err != nil {
		t.Fatalf("GetCapability(AUDIT_COMMANDS) data: %v", err)
	}
	return list.CommandCodes
}

func commandAuditNewHash(t *testing.T, alg tpm2.TPMAlgID) hash.Hash {
	t.Helper()
	switch alg {
	case tpm2.TPMAlgSHA256:
		return sha256.New()
	case tpm2.TPMAlgSHA384:
		return sha512.New384()
	case tpm2.TPMAlgSHA512:
		return sha512.New()
	default:
		t.Fatalf("unsupported audit hash %#x", alg)
		return nil
	}
}

func commandAuditSum(t *testing.T, alg tpm2.TPMAlgID, parts ...[]byte) []byte {
	t.Helper()
	h := commandAuditNewHash(t, alg)
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

func commandAuditCodeDigest(t *testing.T, alg tpm2.TPMAlgID, codes ...tpm2.TPMCC) []byte {
	t.Helper()
	h := commandAuditNewHash(t, alg)
	var cc [4]byte
	for _, code := range codes {
		binary.BigEndian.PutUint32(cc[:], uint32(code))
		h.Write(cc[:])
	}
	return h.Sum(nil)
}

// commandAuditOracle computes the command audit counter and digests from the
// exact wire parameters and response parameters of audited commands.
type commandAuditOracle struct {
	alg           tpm2.TPMAlgID
	counter       uint64
	digest        []byte
	commandDigest []byte
}

func (o *commandAuditOracle) setAlgorithm(t *testing.T, alg tpm2.TPMAlgID, audited ...tpm2.TPMCC) {
	t.Helper()
	o.alg = alg
	o.digest = nil
	o.commandDigest = commandAuditCodeDigest(t, alg, audited...)
}

func (o *commandAuditOracle) extend(t *testing.T, cc tpm2.TPMCC, names, params, responseParams []byte) {
	t.Helper()
	if len(o.digest) == 0 {
		o.counter++
		o.digest = make([]byte, commandAuditNewHash(t, o.alg).Size())
	}
	cp := binary.BigEndian.AppendUint32(nil, uint32(cc))
	cp = append(cp, names...)
	cp = append(cp, params...)
	rp := binary.BigEndian.AppendUint32(nil, 0)
	rp = binary.BigEndian.AppendUint32(rp, uint32(cc))
	rp = append(rp, responseParams...)
	o.digest = commandAuditSum(t, o.alg,
		o.digest,
		commandAuditSum(t, o.alg, cp),
		commandAuditSum(t, o.alg, rp),
	)
}

type commandAuditReport struct {
	rawAttest []byte
	at        *tpm2.TPMSAttest
	ca        *tpm2.TPMSCommandAuditInfo
	sig       tpm2.TPMTSignature
}

func commandAuditQueryRaw(t *testing.T, tr transport.TPM, sign tpm2.TPMHandle, qual []byte) (uint32, []byte) {
	t.Helper()
	return sendCommand(t, tr, tpm2.TPMCCGetCommandAuditDigest,
		[]tpm2.TPMHandle{tpm2.TPMRHEndorsement, sign},
		[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}, {Handle: tpm2.TPMRSPW}},
		commandAuditGetParams(qual))
}

func commandAuditQuery(t *testing.T, tr transport.TPM, sign tpm2.TPMHandle, qual []byte) commandAuditReport {
	t.Helper()
	rc, body := commandAuditQueryRaw(t, tr, sign, qual)
	if rc != 0 {
		t.Fatalf("GetCommandAuditDigest(sign=%#x): rc=0x%x body=%x", sign, rc, body)
	}
	if len(body) < 4 {
		t.Fatalf("GetCommandAuditDigest response has %d bytes: %x", len(body), body)
	}
	paramSize := int(binary.BigEndian.Uint32(body[:4]))
	if paramSize < 2 || 4+paramSize > len(body) {
		t.Fatalf("GetCommandAuditDigest parameterSize=%d body=%x", paramSize, body)
	}
	params := body[4 : 4+paramSize]
	attestSize := int(binary.BigEndian.Uint16(params[:2]))
	if 2+attestSize > len(params) {
		t.Fatalf("GetCommandAuditDigest attestation size=%d params=%x", attestSize, params)
	}
	rawAttest := params[2 : 2+attestSize]
	attest, at := signedEvidenceAttest(t, tpm2.BytesAs2B[tpm2.TPMSAttest](rawAttest))
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](params[2+attestSize:])
	if err != nil {
		t.Fatalf("GetCommandAuditDigest signature: %v", err)
	}
	ca, err := at.Attested.CommandAudit()
	if err != nil {
		t.Fatalf("GetCommandAuditDigest attestation contents: %v", err)
	}
	return commandAuditReport{rawAttest: attest, at: at, ca: ca, sig: *sig}
}

func commandAuditCheckState(t *testing.T, rep commandAuditReport, oracle *commandAuditOracle) {
	t.Helper()
	if rep.at.Magic != tpm2.TPMGeneratedValue || rep.at.Type != tpm2.TPMSTAttestCommandAudit {
		t.Fatalf("magic/type = %#x/%#x, want command audit", rep.at.Magic, rep.at.Type)
	}
	if rep.ca.AuditCounter != oracle.counter {
		t.Fatalf("auditCounter = %d, want %d", rep.ca.AuditCounter, oracle.counter)
	}
	if rep.ca.DigestAlg != oracle.alg {
		t.Fatalf("digestAlg = %#x, want %#x", rep.ca.DigestAlg, oracle.alg)
	}
	if !bytes.Equal(rep.ca.AuditDigest.Buffer, oracle.digest) {
		t.Fatalf("auditDigest = %x, want %x", rep.ca.AuditDigest.Buffer, oracle.digest)
	}
	if !bytes.Equal(rep.ca.CommandDigest.Buffer, oracle.commandDigest) {
		t.Fatalf("commandDigest = %x, want %x", rep.ca.CommandDigest.Buffer, oracle.commandDigest)
	}
}

func commandAuditParamRC(code tpm2.TPMRC, n int) uint32 {
	return uint32(code) | 0x40 | uint32(n<<8)
}

func commandAuditHandleRC(code tpm2.TPMRC, n int) uint32 {
	return uint32(code) | uint32(n<<8)
}

func TestCommandAuditCapabilityAndStatus(t *testing.T) {
	const (
		setCC = tpm2.TPMCCSetCommandCodeAuditStatus
		getCC = tpm2.TPMCCGetCommandAuditDigest
	)
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			words := commandAttributesReadAll(t, tr, 7)
			for _, tc := range []struct {
				cc      tpm2.TPMCC
				handles uint32
			}{
				{setCC, 1},
				{getCC, 2},
			} {
				attr, ok := words[uint32(tc.cc)]
				if !ok {
					t.Fatalf("TPM_CAP_COMMANDS lacks %#x", tc.cc)
				}
				if attr&0xffff != uint32(tc.cc) {
					t.Fatalf("TPMA_CC %#x has command index %#x", attr, attr&0xffff)
				}
				if got := (attr >> 25) & 7; got != tc.handles {
					t.Fatalf("%#x CHandles = %d, want %d", tc.cc, got, tc.handles)
				}
				if attr&(1<<29) != 0 {
					t.Fatalf("%#x is marked vendor-specific", tc.cc)
				}
			}

			oracle := &commandAuditOracle{
				alg:           tpm2.TPMAlgSHA512,
				commandDigest: commandAuditCodeDigest(t, tpm2.TPMAlgSHA512, setCC),
			}
			if codes := commandAuditCapabilityCodes(t, tr); !slices.Equal(codes, []tpm2.TPMCC{setCC}) {
				t.Fatalf("initial audit commands = %x, want [%#x]", codes, setCC)
			}
			rep := commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("initial"))
			commandAuditCheckState(t, rep, oracle)

			rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgSHA256, nil, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(SHA-256): rc=0x%x", rc)
			}
			oracle.setAlgorithm(t, tpm2.TPMAlgSHA256, setCC)
			if codes := commandAuditCapabilityCodes(t, tr); !slices.Equal(codes, []tpm2.TPMCC{setCC}) {
				t.Fatalf("audit commands after algorithm change = %x, want [%#x]", codes, setCC)
			}
			rep = commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("after-alg"))
			commandAuditCheckState(t, rep, oracle)

			set := []tpm2.TPMCC{tpm2.TPMCCReadClock, tpm2.TPMCCGetRandom}
			rc, _, params := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, set, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(list): rc=0x%x", rc)
			}
			wantCodes := []tpm2.TPMCC{setCC, tpm2.TPMCCGetRandom, tpm2.TPMCCReadClock}
			oracle.commandDigest = commandAuditCodeDigest(t, tpm2.TPMAlgSHA256, wantCodes...)
			oracle.extend(t, setCC, commandAuditHandleName(tpm2.TPMRHOwner), params, nil)
			if codes := commandAuditCapabilityCodes(t, tr); !slices.Equal(codes, wantCodes) {
				t.Fatalf("audit commands = %x, want %x", codes, wantCodes)
			}
			rep = commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("after-list"))
			commandAuditCheckState(t, rep, oracle)
		})
	}
}

func TestCommandAuditDigestAndSignedReport(t *testing.T) {
	const setCC = tpm2.TPMCCSetCommandCodeAuditStatus
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			key := signedEvidenceAK(t, tr, tpm2.TPMAlgECC)
			readPub := signedEvidenceReadPublic(t, tr, key)

			rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgSHA256, nil, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(SHA-256): rc=0x%x", rc)
			}
			oracle := &commandAuditOracle{
				alg:           tpm2.TPMAlgSHA256,
				commandDigest: commandAuditCodeDigest(t, tpm2.TPMAlgSHA256, setCC),
			}
			set := []tpm2.TPMCC{tpm2.TPMCCReadClock, tpm2.TPMCCGetRandom}
			rc, _, params := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, set, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(list): rc=0x%x", rc)
			}
			oracle.commandDigest = commandAuditCodeDigest(t, tpm2.TPMAlgSHA256, setCC, tpm2.TPMCCGetRandom, tpm2.TPMCCReadClock)
			oracle.extend(t, setCC, commandAuditHandleName(tpm2.TPMRHOwner), params, nil)

			clockRsp := commandAuditRun(t, tr, tpm2.TPMCCReadClock, nil)
			oracle.extend(t, tpm2.TPMCCReadClock, nil, nil, clockRsp)
			randomParams := []byte{0, 8}
			randomRsp := commandAuditRun(t, tr, tpm2.TPMCCGetRandom, randomParams)
			oracle.extend(t, tpm2.TPMCCGetRandom, nil, randomParams, randomRsp)

			// A NULL signing handle returns the unsigned report and leaves
			// the running audit digest untouched.
			const nullQualifying = "command-audit-null"
			nullRep := commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte(nullQualifying))
			commandAuditCheckState(t, nullRep, oracle)
			if nullRep.sig.SigAlg != tpm2.TPMAlgNull {
				t.Fatalf("NULL signer signature algorithm = %#x", nullRep.sig.SigAlg)
			}
			if !bytes.Equal(nullRep.at.QualifiedSigner.Buffer, commandAuditHandleName(tpm2.TPMRHNull)) {
				t.Fatalf("NULL qualifiedSigner = %x, want %x", nullRep.at.QualifiedSigner.Buffer, commandAuditHandleName(tpm2.TPMRHNull))
			}
			if !bytes.Equal(nullRep.at.ExtraData.Buffer, []byte(nullQualifying)) {
				t.Fatalf("NULL extraData = %q, want %q", nullRep.at.ExtraData.Buffer, nullQualifying)
			}

			const qualifying = "command-audit-signed"
			rep := commandAuditQuery(t, tr, key.ObjectHandle, []byte(qualifying))
			commandAuditCheckState(t, rep, oracle)
			if !bytes.Equal(rep.at.QualifiedSigner.Buffer, readPub.QualifiedName.Buffer) {
				t.Fatalf("qualifiedSigner = %x, want %x", rep.at.QualifiedSigner.Buffer, readPub.QualifiedName.Buffer)
			}
			if !bytes.Equal(rep.at.ExtraData.Buffer, []byte(qualifying)) {
				t.Fatalf("extraData = %q, want %q", rep.at.ExtraData.Buffer, qualifying)
			}
			sum := sha256.Sum256(rep.rawAttest)
			signedEvidenceVerify(t, key, tpm2.TPMAlgECC, sum[:], rep.sig)

			// A signed report clears the running digest but retains the
			// counter, algorithm and command list.
			oracle.digest = nil
			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("after-signed")), oracle)

			clockRsp = commandAuditRun(t, tr, tpm2.TPMCCReadClock, nil)
			oracle.extend(t, tpm2.TPMCCReadClock, nil, nil, clockRsp)
			rep = commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("after-clear-command"))
			commandAuditCheckState(t, rep, oracle)

			// Changing the algorithm clears the report digest without
			// incrementing the counter or dropping the audited command list.
			rc, _, _ = commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgSHA384, nil, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(SHA-384): rc=0x%x", rc)
			}
			oracle.setAlgorithm(t, tpm2.TPMAlgSHA384, setCC, tpm2.TPMCCGetRandom, tpm2.TPMCCReadClock)
			rep = commandAuditQuery(t, tr, key.ObjectHandle, []byte("cleared"))
			commandAuditCheckState(t, rep, oracle)
			sum = sha256.Sum256(rep.rawAttest)
			signedEvidenceVerify(t, key, tpm2.TPMAlgECC, sum[:], rep.sig)
			oracle.digest = nil

			clear := []tpm2.TPMCC{tpm2.TPMCCReadClock, tpm2.TPMCCGetRandom}
			rc, _, params = commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, nil, clear)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(clear): rc=0x%x", rc)
			}
			oracle.commandDigest = commandAuditCodeDigest(t, tpm2.TPMAlgSHA384, setCC)
			oracle.extend(t, setCC, commandAuditHandleName(tpm2.TPMRHOwner), params, nil)
			rep = commandAuditQuery(t, tr, key.ObjectHandle, []byte("after-clear"))
			commandAuditCheckState(t, rep, oracle)
			sum = sha256.Sum256(rep.rawAttest)
			signedEvidenceVerify(t, key, tpm2.TPMAlgECC, sum[:], rep.sig)
			oracle.digest = nil
		})
	}
}

func TestCommandAuditRefusalsAndRetainedState(t *testing.T) {
	const (
		setCC = tpm2.TPMCCSetCommandCodeAuditStatus
		getCC = tpm2.TPMCCGetCommandAuditDigest
	)
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgSHA256, nil, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(SHA-256): rc=0x%x", rc)
			}
			oracle := &commandAuditOracle{
				alg:           tpm2.TPMAlgSHA256,
				commandDigest: commandAuditCodeDigest(t, tpm2.TPMAlgSHA256, setCC),
			}
			set := []tpm2.TPMCC{tpm2.TPMCCReadClock, tpm2.TPMCCGetRandom}
			rc, _, params := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, set, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(list): rc=0x%x", rc)
			}
			wantCodes := []tpm2.TPMCC{setCC, tpm2.TPMCCGetRandom, tpm2.TPMCCReadClock}
			oracle.commandDigest = commandAuditCodeDigest(t, tpm2.TPMAlgSHA256, wantCodes...)
			oracle.extend(t, setCC, commandAuditHandleName(tpm2.TPMRHOwner), params, nil)
			oracle.extend(t, tpm2.TPMCCReadClock, nil, nil, commandAuditRun(t, tr, tpm2.TPMCCReadClock, nil))

			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("before")), oracle)

			for _, tc := range []struct {
				name  string
				set   []tpm2.TPMCC
				clear []tpm2.TPMCC
			}{
				{"set", []tpm2.TPMCC{tpm2.TPMCCGetRandom}, nil},
				{"clear", nil, []tpm2.TPMCC{tpm2.TPMCCReadClock}},
			} {
				rc, body, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgSHA384, tc.set, tc.clear)
				if want := commandAuditParamRC(tpm2.TPMRCValue, 1); rc != want || len(body) != 0 {
					t.Fatalf("mixed algorithm+%s list: rc=0x%x body=%x, want 0x%x", tc.name, rc, body, want)
				}
			}
			rc, body, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgAES, nil, nil)
			if want := commandAuditParamRC(tpm2.TPMRCHash, 1); rc != want || len(body) != 0 {
				t.Fatalf("invalid audit hash: rc=0x%x body=%x, want 0x%x", rc, body, want)
			}
			for _, h := range []tpm2.TPMHandle{tpm2.TPMRHEndorsement, tpm2.TPMRHLockout, tpm2.TPMRHNull, tpm2.TPMRHPlatformNV} {
				rc, body, _ := commandAuditSet(t, tr, h, tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCGetRandom}, nil)
				if want := commandAuditHandleRC(tpm2.TPMRCValue, 1); rc != want || len(body) != 0 {
					t.Fatalf("SetCommandCodeAuditStatus(auth=%#x): rc=0x%x body=%x, want 0x%x", h, rc, body, want)
				}
			}
			params = commandAuditSetParams(tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCGetRandom}, nil)
			rc, body = sendCommand(t, tr, setCC, []tpm2.TPMHandle{tpm2.TPMRHOwner}, nil, params)
			if want := uint32(tpm2.TPMRCAuthMissing); rc != want || len(body) != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(no session): rc=0x%x body=%x, want 0x%x", rc, body, want)
			}
			pw := []tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}, {Handle: tpm2.TPMRSPW}}
			for _, h := range []tpm2.TPMHandle{tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHNull, tpm2.TPMRHLockout} {
				rc, body := sendCommand(t, tr, getCC, []tpm2.TPMHandle{h, tpm2.TPMRHNull}, pw, commandAuditGetParams(nil))
				if want := commandAuditHandleRC(tpm2.TPMRCValue, 1); rc != want || len(body) != 0 {
					t.Fatalf("GetCommandAuditDigest(admin=%#x): rc=0x%x body=%x, want 0x%x", h, rc, body, want)
				}
			}
			rc, body = sendCommand(t, tr, getCC, []tpm2.TPMHandle{tpm2.TPMRHEndorsement, tpm2.TPMRHOwner}, pw, commandAuditGetParams(nil))
			if want := commandAuditHandleRC(tpm2.TPMRCValue, 2); rc != want || len(body) != 0 {
				t.Fatalf("GetCommandAuditDigest(sign=owner): rc=0x%x body=%x, want 0x%x", rc, body, want)
			}

			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("after-refusals")), oracle)
			if codes := commandAuditCapabilityCodes(t, tr); !slices.Equal(codes, wantCodes) {
				t.Fatalf("audit commands after refusals = %x, want %x", codes, wantCodes)
			}
			randomParams := []byte{0, 8}
			randomRsp := commandAuditRun(t, tr, tpm2.TPMCCGetRandom, randomParams)
			oracle.extend(t, tpm2.TPMCCGetRandom, nil, randomParams, randomRsp)
			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("continued")), oracle)

			rc, _, params = commandAuditSet(t, tr, tpm2.TPMRHPlatform, tpm2.TPMAlgNull, nil, nil)
			if rc != 0 {
				t.Fatalf("SetCommandCodeAuditStatus(platform): rc=0x%x", rc)
			}
			oracle.extend(t, setCC, commandAuditHandleName(tpm2.TPMRHPlatform), params, nil)
			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, []byte("platform")), oracle)
		})
	}
}

// Capture the wire bytes before the client can decrypt the response in place.
type auditExchange struct {
	transport.TPM
	request, response []byte
}

func (x *auditExchange) Send(cmd []byte) ([]byte, error) {
	x.request = bytes.Clone(cmd)
	rsp, err := x.TPM.Send(cmd)
	x.response = bytes.Clone(rsp)
	return rsp, err
}

func TestCommandAuditProtectedExchange(t *testing.T) {
	const set = tpm2.TPMCCSetCommandCodeAuditStatus
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			session, closeSession, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))
			if err != nil {
				t.Fatal(err)
			}
			defer closeSession()
			rc, _, params := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCHash}, nil)
			if rc != 0 {
				t.Fatalf("enable audit: %#x", rc)
			}
			oracle := &commandAuditOracle{alg: tpm2.TPMAlgSHA512, commandDigest: commandAuditCodeDigest(t, tpm2.TPMAlgSHA512, set, tpm2.TPMCCHash)}
			oracle.extend(t, set, commandAuditHandleName(tpm2.TPMRHOwner), params, nil)

			wire := &auditExchange{TPM: tr}
			data := []byte("audit the wire parameters")
			reply, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: bytes.Clone(data)}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHNull}).Execute(wire, session)
			if err != nil {
				t.Fatal(err)
			}
			// Hash has no handles. Skip the request authorization area and
			// exclude the response authorization area from the two hashes.
			request := wire.request[14+binary.BigEndian.Uint32(wire.request[10:]):]
			response := wire.response[14 : 14+binary.BigEndian.Uint32(wire.response[10:])]
			if bytes.Contains(request, data) || bytes.Contains(response, reply.OutHash.Buffer) {
				t.Fatal("expected protection in both directions")
			}
			oracle.extend(t, tpm2.TPMCCHash, nil, request, response)
			commandAuditCheckState(t, commandAuditQuery(t, tr, tpm2.TPMRHNull, nil), oracle)
		})
	}
}

func TestCommandAuditListBounds(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			list := slices.Repeat([]tpm2.TPMCC{tpm2.TPMCCReadClock}, 254)
			rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, list, nil)
			if rc != 0 {
				t.Fatalf("254 codes: %#x", rc)
			}
			before := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
			high := variableNVInventoryProperty(t, tr, tpm2.TPMPTAuditCounter0)
			low := variableNVInventoryProperty(t, tr, tpm2.TPMPTAuditCounter1)
			if got := uint64(high)<<32 | uint64(low); got != 1 || got != before.AuditCounter {
				t.Fatalf("counter properties %d, report %d", got, before.AuditCounter)
			}
			oversize := append(list, tpm2.TPMCCGetRandom)
			for i, args := range [][2][]tpm2.TPMCC{{oversize, nil}, {{tpm2.TPMCCGetRandom}, oversize}} {
				rc, _, _ = commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, args[0], args[1])
				if want := commandAuditParamRC(tpm2.TPMRCSize, i+2); rc != want {
					t.Fatalf("255 codes, parameter %d: %#x, want %#x", i+2, rc, want)
				}
			}
			after := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
			if !bytes.Equal(tpm2.Marshal(*before), tpm2.Marshal(*after)) {
				t.Fatal("oversized lists changed the audit state")
			}
		})
	}
}

func TestCommandAuditOwnershipClear(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCReadClock}, nil)
			if rc != 0 {
				t.Fatal(rc)
			}
			before := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
			if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			after := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
			if before.AuditCounter != 1 {
				t.Fatalf("before Clear: audit counter %d", before.AuditCounter)
			}
			// Clear resets the counter independently of the active log.
			before.AuditCounter = 0
			if !bytes.Equal(tpm2.Marshal(*before), tpm2.Marshal(*after)) {
				t.Fatalf("after Clear: counter %d, digest unchanged %t", after.AuditCounter, bytes.Equal(before.AuditDigest.Buffer, after.AuditDigest.Buffer))
			}
		})
	}
}
