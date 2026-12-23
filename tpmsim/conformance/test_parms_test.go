package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// tpOpenTestParms opens a TPM whose profile includes the platform commands.
func tpOpenTestParms(t *testing.T, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(opts...)
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Builder.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func tpRSAParms(p *tpm2.TPMSRSAParms) tpm2.TPMTPublicParms {
	return tpm2.TPMTPublicParms{
		Type:       tpm2.TPMAlgRSA,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, p),
	}
}

func tpECCParms(p *tpm2.TPMSECCParms) tpm2.TPMTPublicParms {
	return tpm2.TPMTPublicParms{
		Type:       tpm2.TPMAlgECC,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, p),
	}
}

func tpTestParmsCall(s *tpmsim.TPM, p tpm2.TPMTPublicParms) error {
	_, err := (tpm2.TestParms{Parameters: p}).Execute(s.Transport())
	return err
}

func tpRawTestParms(t *testing.T, s *tpmsim.TPM, params []byte) (uint32, []byte) {
	t.Helper()
	cmd := make([]byte, 10+len(params))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(tpm2.TPMCCTestParms))
	copy(cmd[10:], params)
	out, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(TPM2_TestParms): %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("TPM2_TestParms response is %d bytes: %x", len(out), out)
	}
	if tag := binary.BigEndian.Uint16(out[0:2]); tag != uint16(tpm2.TPMSTNoSessions) {
		t.Fatalf("TPM2_TestParms response tag 0x%x", tag)
	}
	if size := int(binary.BigEndian.Uint32(out[2:6])); size != len(out) {
		t.Fatalf("TPM2_TestParms response size %d, have %d", size, len(out))
	}
	return binary.BigEndian.Uint32(out[6:10]), append([]byte(nil), out[10:]...)
}

func tpParam1(base tpm2.TPMRC) uint32 {
	return uint32(base) | 0x40 | (1 << 8)
}

func TestTestParmsRequiresPlatformProfile(t *testing.T) {
	// WithPlatformCommands returns a copy, so ignoring its result leaves the
	// default profile without TPM2_TestParms.
	defaults := tpmsim.DefaultProfile()
	_ = defaults.WithPlatformCommands()
	off, err := tpmsim.NewBuilder().Profile(defaults).With(tpmsim.WithSeed([]byte("test-parms-off"))).Open()
	if err != nil {
		t.Fatalf("Open default: %v", err)
	}
	t.Cleanup(func() { _ = off.Close() })
	rsa := tpm2.TPMSRSAParms{KeyBits: 2048}
	if rc, body := tpRawTestParms(t, off, tpm2.Marshal(tpRSAParms(&rsa))); rc != uint32(tpm2.TPMRCCommandCode) || len(body) != 0 {
		t.Fatalf("default profile: rc=0x%x body=%x, want TPM_RC_COMMAND_CODE", rc, body)
	}

	on := tpOpenTestParms(t, tpmsim.WithSeed([]byte("test-parms-on")))
	if rc, body := tpRawTestParms(t, on, tpm2.Marshal(tpRSAParms(&rsa))); rc != 0 || len(body) != 0 {
		t.Fatalf("platform profile: rc=0x%x body=%x, want success", rc, body)
	}
}

func TestTestParmsTypedSuccess(t *testing.T) {
	s := tpOpenTestParms(t, tpmsim.WithSeed([]byte("test-parms-ok")))
	rsaCases := []tpm2.TPMSRSAParms{
		{KeyBits: 2048},
		{KeyBits: 3072},
		{KeyBits: 4096},
		{
			KeyBits: 2048,
			Scheme: tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
		},
		{
			KeyBits: 2048,
			Scheme: tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgRSAPSS,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256}),
			},
		},
	}
	for i := range rsaCases {
		if err := tpTestParmsCall(s, tpRSAParms(&rsaCases[i])); err != nil {
			t.Fatalf("RSA case %d: %v", i, err)
		}
	}

	eccCases := []tpm2.TPMSECCParms{
		{CurveID: tpm2.TPMECCNistP256},
		{CurveID: tpm2.TPMECCNistP384},
		{CurveID: tpm2.TPMECCNistP521},
		{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
		},
	}
	for i := range eccCases {
		if err := tpTestParmsCall(s, tpECCParms(&eccCases[i])); err != nil {
			t.Fatalf("ECC case %d: %v", i, err)
		}
	}

	// The low-range EK parameter templates carry AES symmetric parameters and
	// are valid public parameter blocks too.
	for _, tmpl := range []tpm2.TPMTPublic{tpm2.RSAEKTemplate, tpm2.ECCEKTemplate} {
		if err := tpTestParmsCall(s, tpm2.TPMTPublicParms{Type: tmpl.Type, Parameters: tmpl.Parameters}); err != nil {
			t.Fatalf("%v EK params: %v", tmpl.Type, err)
		}
	}
}

func TestTestParmsUnsupportedParameters(t *testing.T) {
	s := tpOpenTestParms(t, tpmsim.WithSeed([]byte("test-parms-bad")))

	for _, rsa := range []tpm2.TPMSRSAParms{
		{KeyBits: 512},
		{KeyBits: 1024},
		{KeyBits: 2049},
		{KeyBits: 8192},
	} {
		p := tpRSAParms(&rsa)
		if err := tpTestParmsCall(s, p); !errors.Is(err, tpm2.TPMRCKeySize) {
			t.Errorf("RSA keyBits %d: %v, want TPM_RC_KEY_SIZE", rsa.KeyBits, err)
		}
		if rc, body := tpRawTestParms(t, s, tpm2.Marshal(p)); rc != tpParam1(tpm2.TPMRCKeySize) || len(body) != 0 {
			t.Errorf("RSA keyBits %d raw: rc=0x%x body=%x, want 0x%x", rsa.KeyBits, rc, body, tpParam1(tpm2.TPMRCKeySize))
		}
	}

	for _, ecc := range []tpm2.TPMSECCParms{
		{CurveID: tpm2.TPMECCNistP192},
		{CurveID: tpm2.TPMECCNistP224},
	} {
		p := tpECCParms(&ecc)
		if err := tpTestParmsCall(s, p); !errors.Is(err, tpm2.TPMRCCurve) {
			t.Errorf("ECC curve %#x: %v, want TPM_RC_CURVE", uint16(ecc.CurveID), err)
		}
		if rc, body := tpRawTestParms(t, s, tpm2.Marshal(p)); rc != tpParam1(tpm2.TPMRCCurve) || len(body) != 0 {
			t.Errorf("ECC curve %#x raw: rc=0x%x body=%x, want 0x%x", uint16(ecc.CurveID), rc, body, tpParam1(tpm2.TPMRCCurve))
		}
	}

	badHash := tpm2.TPMSRSAParms{
		KeyBits: 2048,
		Scheme: tpm2.TPMTRSAScheme{
			Scheme:  tpm2.TPMAlgRSASSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA3256}),
		},
	}
	if err := tpTestParmsCall(s, tpRSAParms(&badHash)); !errors.Is(err, tpm2.TPMRCHash) {
		t.Fatalf("unsupported hash: %v, want TPM_RC_HASH", err)
	}

	// An unsupported key type is TPM_RC_TYPE parameter 1.
	for _, typ := range []tpm2.TPMAlgID{tpm2.TPMAlgSymCipher, tpm2.TPMAlgNull, tpm2.TPMAlgID(0x7fff)} {
		params := make([]byte, 2)
		binary.BigEndian.PutUint16(params, uint16(typ))
		if rc, body := tpRawTestParms(t, s, params); rc != tpParam1(tpm2.TPMRCType) || len(body) != 0 {
			t.Errorf("type %#x: rc=0x%x body=%x, want 0x%x", uint16(typ), rc, body, tpParam1(tpm2.TPMRCType))
		}
	}
}

func TestTestParmsMalformedWire(t *testing.T) {
	s := tpOpenTestParms(t, tpmsim.WithSeed([]byte("test-parms-wire")))
	rsa := tpm2.TPMSRSAParms{KeyBits: 2048}
	validRSA := tpm2.Marshal(tpRSAParms(&rsa))
	ecc := tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}
	validECC := tpm2.Marshal(tpECCParms(&ecc))

	if rc, body := tpRawTestParms(t, s, validRSA); rc != 0 || len(body) != 0 {
		t.Fatalf("valid RSA wire: rc=0x%x body=%x", rc, body)
	}
	if rc, body := tpRawTestParms(t, s, validECC); rc != 0 || len(body) != 0 {
		t.Fatalf("valid ECC wire: rc=0x%x body=%x", rc, body)
	}

	// Truncation identifies the missing parameter. Extra bytes are a size
	// error on the whole command.
	truncated := [][]byte{
		nil,
		{0x00},
		validRSA[:1],
		validRSA[:4],
		validRSA[:len(validRSA)-1],
		validECC[:len(validECC)-1],
	}
	for _, params := range truncated {
		if rc, body := tpRawTestParms(t, s, params); rc != tpParam1(tpm2.TPMRCInsufficient) || len(body) != 0 {
			t.Errorf("truncated params %x: rc=0x%x body=%x, want 0x%x", params, rc, body, tpParam1(tpm2.TPMRCInsufficient))
		}
	}
	withTrailer := append(append([]byte(nil), validRSA...), 0x00)
	if rc, body := tpRawTestParms(t, s, withTrailer); rc != uint32(tpm2.TPMRCSize) || len(body) != 0 {
		t.Errorf("trailing byte: rc=0x%x body=%x, want 0x%x", rc, body, uint32(tpm2.TPMRCSize))
	}

	// A well-formed prefix that names an unsupported scheme is a typed scheme
	// failure rather than a length failure.
	badScheme := []byte{0x00, 0x01, 0x00, 0x10, 0x00, 0x18} // RSA, NULL symmetric, ECDSA
	if rc, body := tpRawTestParms(t, s, badScheme); rc != tpParam1(tpm2.TPMRCScheme) || len(body) != 0 {
		t.Errorf("RSA with ECDSA scheme: rc=0x%x body=%x, want 0x%x", rc, body, tpParam1(tpm2.TPMRCScheme))
	}
}

func TestTestParmsDoesNotChangeState(t *testing.T) {
	now := time.Date(2035, 6, 7, 8, 9, 10, 0, time.UTC)
	s := tpOpenTestParms(t,
		tpmsim.WithClock(func() time.Time { return now }),
		tpmsim.WithSeed([]byte("test-parms-state")))
	before, err := s.State()
	if err != nil {
		t.Fatalf("State before: %v", err)
	}
	rsa := tpm2.TPMSRSAParms{KeyBits: 2048}
	if err := tpTestParmsCall(s, tpRSAParms(&rsa)); err != nil {
		t.Fatalf("TestParms RSA: %v", err)
	}
	badRSA := tpm2.TPMSRSAParms{KeyBits: 1024}
	if err := tpTestParmsCall(s, tpRSAParms(&badRSA)); !errors.Is(err, tpm2.TPMRCKeySize) {
		t.Fatalf("TestParms bad RSA: %v", err)
	}
	ecc := tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}
	if err := tpTestParmsCall(s, tpECCParms(&ecc)); err != nil {
		t.Fatalf("TestParms ECC: %v", err)
	}
	after, err := s.State()
	if err != nil {
		t.Fatalf("State after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("TPM2_TestParms changed the TPM state image")
	}
	if events := s.Events(); len(events) != 0 {
		t.Fatalf("TPM2_TestParms recorded %d fault events", len(events))
	}
}
