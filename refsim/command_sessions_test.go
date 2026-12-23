package refsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"example.org/tpmsim"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Only the extra HMAC session protects the first parameter. Policy
// commands have a distinct trial session in their handle area.
func TestPlatformParameterProtection(t *testing.T) {
	for _, engine := range stateEngines() {
		for _, tc := range []struct{ op, dir string }{
			{"GetRandom", "out"}, // supported control
			{"GetTestResult", "out"},
			{"StartAuthSession", "in"}, {"StartAuthSession", "out"},
			{"PolicySecret", "in"}, {"PolicySecret", "out"},
			{"PolicyPCR", "in"}, {"PolicyGetDigest", "out"},
		} {
			op, direction := tc.op, tc.dir
			t.Run(engine+"/"+op+"/"+direction, func(t *testing.T) {
				tr := stateEngine(t, engine)
				starter := tpm2.StartAuthSession{
					TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
					NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
					SessionType: tpm2.TPMSETrial,
					Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
					AuthHash:    tpm2.TPMAlgSHA256,
				}
				option := tpm2.AESEncryption(128, tpm2.EncryptIn)
				if direction == "out" {
					option = tpm2.AESEncryption(128, tpm2.EncryptOut)
				}
				session, done, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, option)
				if err != nil {
					t.Fatal(err)
				}
				defer done()
				if op == "GetTestResult" {
					err = protectedTestResult(tr, session)
				} else if op == "GetRandom" {
					var draw *tpm2.GetRandomResponse
					draw, err = (tpm2.GetRandom{BytesRequested: 8}).Execute(tr, session)
					if err == nil && len(draw.RandomBytes.Buffer) != 8 {
						t.Fatalf("GetRandom returned %d bytes, want 8", len(draw.RandomBytes.Buffer))
					}
				} else if op == "StartAuthSession" {
					var opened *tpm2.StartAuthSessionResponse
					opened, err = starter.Execute(tr, session)
					if err == nil && len(opened.NonceTPM.Buffer) != 32 {
						t.Fatal("wrong TPM nonce length")
					}
				} else {
					p, errStart := starter.Execute(tr)
					if errStart != nil {
						t.Fatal(errStart)
					}
					switch op {
					case "PolicySecret":
						_, err = (tpm2.PolicySecret{
							AuthHandle: tpm2.TPMRHEndorsement, PolicySession: p.SessionHandle, NonceTPM: p.NonceTPM,
						}).Execute(tr, session)
					case "PolicyPCR":
						_, err = (tpm2.PolicyPCR{
							PolicySession: p.SessionHandle, PcrDigest: tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
							Pcrs: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
								{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1, 0, 0}},
							}},
						}).Execute(tr, session)
					case "PolicyGetDigest":
						var digest *tpm2.PolicyGetDigestResponse
						digest, err = (tpm2.PolicyGetDigest{PolicySession: p.SessionHandle}).Execute(tr, session)
						if err == nil && !bytes.Equal(digest.PolicyDigest.Buffer, make([]byte, 32)) {
							t.Fatal("expected a fresh SHA-256 policy digest")
						}
					default:
						t.Fatalf("unhandled operation %s", op)
					}
				}

				if err != nil {
					t.Fatalf("protected exchange failed: %v", err)
				}
			})
		}
	}
}

// go-tpm v0.9.8 has a command code but no typed GetTestResult command.
func protectedTestResult(tr transport.TPM, a tpm2.Session) error {
	const cc = tpm2.TPMCCGetTestResult
	if err := a.NewNonceCaller(); err != nil {
		return err
	}
	sess, err := a.Authorize(cc, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	authorization := tpm2.Marshal(*sess)
	var cmd []byte
	cmd = binary.BigEndian.AppendUint16(cmd, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(14+len(authorization)))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(authorization)))
	rsp, err := tr.Send(append(cmd, authorization...))
	if err != nil {
		return err
	}
	if len(rsp) < 10 || int(binary.BigEndian.Uint32(rsp[2:])) != len(rsp) {
		return fmt.Errorf("incomplete response")
	}
	if rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:])); rc != 0 {
		return rc
	}
	if len(rsp) < 14 {
		return fmt.Errorf("missing parameters")
	}
	n := int(binary.BigEndian.Uint32(rsp[10:]))
	if n < 6 || n > len(rsp)-14 {
		return fmt.Errorf("bad response size")
	}
	params := rsp[14 : 14+n]
	reply, err := tpm2.Unmarshal[tpm2.TPMSAuthResponse](rsp[14+n:])
	if err != nil {
		return err
	}
	if err = a.Validate(0, cc, params, nil, 0, reply); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(params))
	if size+6 != len(params) {
		return fmt.Errorf("bad test data size")
	}
	if err = a.Decrypt(params[2 : 2+size]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(params[size+2:]) != 0 {
		return fmt.Errorf("self test failed")
	}
	return nil
}

// A TPMS_PCR_SELECTION with a short bitmap isolates parameter attribution.
func TestPCRSelectionParameterNumber(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
				{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1}},
			}}
			_, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(tr)
			t.Logf("%s PCR_Read selection in P1 => %v", engine, err)
			wantValueAtParameter(t, err, 1)
			_, err = (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate), CreationPCR: sel}).Execute(tr)
			t.Logf("%s CreatePrimary selection in P4 => %v", engine, err)
			wantValueAtParameter(t, err, 4)
		})
	}
}

func platformOrReference(t *testing.T, engine string) transport.TPMCloser {
	t.Helper()
	var tr transport.TPMCloser
	if engine == "platform" {
		d, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Open()
		if err != nil {
			t.Fatal(err)
		}
		tr = d.Transport()
	} else if engine == "Microsoft" {
		d, err := simulator.GetWithFixedSeedInsecure(7)
		if err != nil {
			t.Fatal(err)
		}
		tr = transport.FromReadWriteCloser(d)
	} else {
		t.Fatalf("unknown engine %q", engine)
	}
	return tr
}

// Use actual saved context bytes. The handle is in a different area for
// ContextSave and FlushContext, so place the session area explicitly.
func TestContextCommandsRejectSessions(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			obj, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			save, err := (tpm2.ContextSave{SaveHandle: obj.ObjectHandle}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			h := binary.BigEndian.AppendUint32(nil, uint32(obj.ObjectHandle))
			pw := tpm2.Marshal(tpm2.TPMSAuthCommand{Handle: tpm2.TPMRSPW})
			for _, cmd := range []struct {
				name            string
				cc              tpm2.TPMCC
				handles, params []byte
			}{
				{"ContextSave", tpm2.TPMCCContextSave, h, nil},
				{"ContextLoad", tpm2.TPMCCContextLoad, nil, tpm2.Marshal(save.Context)},
				{"FlushContext", tpm2.TPMCCFlushContext, nil, h},
			} {
				wire := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
				wire = binary.BigEndian.AppendUint32(wire, uint32(14+len(pw)+len(cmd.handles)+len(cmd.params)))
				wire = binary.BigEndian.AppendUint32(wire, uint32(cmd.cc))
				wire = append(wire, cmd.handles...)
				wire = binary.BigEndian.AppendUint32(wire, uint32(len(pw)))
				wire = append(wire, pw...)
				rsp, err := tr.Send(append(wire, cmd.params...))
				if err != nil {
					t.Fatal(err)
				}
				if len(rsp) < 10 || int(binary.BigEndian.Uint32(rsp[2:])) != len(rsp) {
					t.Fatal("incomplete response")
				}

				if rc := tpm2.TPMRC(responseCode(rsp)); rc != tpm2.TPMRCAuthContext {
					t.Errorf("%s returned %v, want TPM_RC_AUTH_CONTEXT (Part 3 §5.5)", cmd.name, rc)
				}
			}
			// Refused flushes must leave the object loaded. A valid flush removes it.
			read := tpm2.ReadPublic{ObjectHandle: obj.ObjectHandle}
			if _, err := read.Execute(tr); err != nil {
				t.Fatalf("after refused flush: %v", err)
			}
			if _, err := (tpm2.FlushContext{FlushHandle: obj.ObjectHandle}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			if _, err := read.Execute(tr); protectedPolicyLockoutRC(err) != uint32(tpm2.TPMRCReferenceH0) {
				t.Fatalf("after flush: %v, want REFERENCE_H0", err)
			}

		})
	}
}

func wantValueAtParameter(t *testing.T, err error, want int) {
	t.Helper()
	var detail tpm2.TPMFmt1Error
	if !errors.Is(err, tpm2.TPMRCValue) || !errors.As(err, &detail) {
		t.Errorf("expected a format-one TPM_RC_VALUE, got %v", err)
		return
	}
	if ok, n := detail.Parameter(); !ok || n != want {
		t.Errorf("expected error on parameter %d, got %v", want, err)
	}
}
