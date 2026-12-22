package tpmsim

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	nvAuthNormalizationPaddedIndex   = tpm2.TPMHandle(0x01500401)
	nvAuthNormalizationEmptyIndex    = tpm2.TPMHandle(0x01500402)
	nvAuthNormalizationPlainIndex    = tpm2.TPMHandle(0x01500403)
	nvAuthNormalizationRejectedIndex = tpm2.TPMHandle(0x01500404)
	nvAuthNormalizationRotationIndex = tpm2.TPMHandle(0x01500405)
	nvAuthNormalizationControlIndex  = tpm2.TPMHandle(0x01500406)
)

// nvAuthNormalizationSession is a minimal policy-session client. It computes
// HMACs without trimming leading or interior zero bytes from the authValue.
type nvAuthNormalizationSession struct {
	handle       tpm2.TPMHandle
	nonceCaller  []byte
	nonceTPM     []byte
	requestAuth  []byte
	responseAuth []byte
}

func (s *nvAuthNormalizationSession) Init(transport.TPM) error           { return nil }
func (s *nvAuthNormalizationSession) CleanupFailure(transport.TPM) error { return nil }
func (s *nvAuthNormalizationSession) NonceTPM() tpm2.TPM2BNonce {
	return tpm2.TPM2BNonce{Buffer: append([]byte(nil), s.nonceTPM...)}
}
func (s *nvAuthNormalizationSession) NewNonceCaller() error { return nil }
func (s *nvAuthNormalizationSession) IsEncryption() bool    { return false }
func (s *nvAuthNormalizationSession) IsDecryption() bool    { return false }
func (s *nvAuthNormalizationSession) Encrypt([]byte) error  { return nil }
func (s *nvAuthNormalizationSession) Decrypt([]byte) error  { return nil }
func (s *nvAuthNormalizationSession) Handle() tpm2.TPMHandle {
	return s.handle
}

func (s *nvAuthNormalizationSession) Authorize(cc tpm2.TPMCC, params, _ []byte, names []tpm2.TPM2BName, _ int) (*tpm2.TPMSAuthCommand, error) {
	h := sha256.New()
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], uint32(cc))
	h.Write(word[:])
	for _, name := range names {
		h.Write(name.Buffer)
	}
	h.Write(params)
	mac := hmac.New(sha256.New, s.requestAuth)
	mac.Write(h.Sum(nil))
	mac.Write(s.nonceCaller)
	mac.Write(s.nonceTPM)
	mac.Write([]byte{1})
	return &tpm2.TPMSAuthCommand{
		Handle:        s.handle,
		Nonce:         tpm2.TPM2BNonce{Buffer: append([]byte(nil), s.nonceCaller...)},
		Attributes:    tpm2.TPMASession{ContinueSession: true},
		Authorization: tpm2.TPM2BData{Buffer: mac.Sum(nil)},
	}, nil
}

func (s *nvAuthNormalizationSession) Validate(rc tpm2.TPMRC, cc tpm2.TPMCC, params []byte, _ []tpm2.TPM2BName, _ int, auth *tpm2.TPMSAuthResponse) error {
	if !auth.Attributes.ContinueSession {
		return errors.New("NV_ChangeAuth response did not continue the policy session")
	}
	h := sha256.New()
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], uint32(rc))
	h.Write(word[:])
	binary.BigEndian.PutUint32(word[:], uint32(cc))
	h.Write(word[:])
	h.Write(params)
	mac := hmac.New(sha256.New, s.responseAuth)
	mac.Write(h.Sum(nil))
	mac.Write(auth.Nonce.Buffer)
	mac.Write(s.nonceCaller)
	mac.Write([]byte{1})
	if !hmac.Equal(mac.Sum(nil), auth.Authorization.Buffer) {
		return errors.New("NV_ChangeAuth response authorization HMAC mismatch")
	}
	s.nonceTPM = append([]byte(nil), auth.Nonce.Buffer...)
	return nil
}

func nvAuthNormalizationChangeAuthPolicy(t *testing.T) []byte {
	t.Helper()
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatalf("NewPolicyCalculator: %v", err)
	}
	if err := (tpm2.PolicyCommandCode{Code: tpm2.TPMCCNVChangeAuth}).Update(calc); err != nil {
		t.Fatalf("PolicyCommandCode.Update: %v", err)
	}
	if err := (tpm2.PolicyAuthValue{}).Update(calc); err != nil {
		t.Fatalf("PolicyAuthValue.Update: %v", err)
	}
	return append([]byte(nil), calc.Hash().Digest...)
}

func nvAuthNormalizationPolicy(t *testing.T, tr transport.TPM, requestAuth, responseAuth []byte) (*nvAuthNormalizationSession, func() error) {
	t.Helper()
	nonce := bytes.Repeat([]byte{0x33}, 32)
	rsp, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: append([]byte(nil), nonce...)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	handle := rsp.SessionHandle
	closeSess := func() error {
		_, err := (tpm2.FlushContext{FlushHandle: handle}).Execute(tr)
		return err
	}
	if _, err := (tpm2.PolicyCommandCode{PolicySession: handle, Code: tpm2.TPMCCNVChangeAuth}).Execute(tr); err != nil {
		closeSess()
		t.Fatalf("PolicyCommandCode: %v", err)
	}
	if _, err := (tpm2.PolicyAuthValue{PolicySession: handle}).Execute(tr); err != nil {
		closeSess()
		t.Fatalf("PolicyAuthValue: %v", err)
	}
	return &nvAuthNormalizationSession{
		handle:       handle,
		nonceCaller:  append([]byte(nil), nonce...),
		nonceTPM:     append([]byte(nil), rsp.NonceTPM.Buffer...),
		requestAuth:  append([]byte(nil), requestAuth...),
		responseAuth: append([]byte(nil), responseAuth...),
	}, closeSess
}

func nvAuthNormalizationRawChangeAuth(t *testing.T, tr transport.TPM, sess tpm2.Session, idx tpm2.TPMHandle, name, newAuth []byte, validate bool) uint32 {
	t.Helper()
	params := tpm2.Marshal(tpm2.TPM2BAuth{Buffer: newAuth})
	names := []tpm2.TPM2BName{{Buffer: append([]byte(nil), name...)}}
	auth, err := sess.Authorize(tpm2.TPMCCNVChangeAuth, params, nil, names, 0)
	if err != nil {
		t.Fatalf("authorize NV_ChangeAuth: %v", err)
	}
	area := tpm2.Marshal(*auth)

	var cmd []byte
	cmd = binary.BigEndian.AppendUint16(cmd, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 0)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCNVChangeAuth))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(idx))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(area)))
	cmd = append(cmd, area...)
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))

	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("Send(NV_ChangeAuth): %v", err)
	}
	if len(rsp) < 10 || int(binary.BigEndian.Uint32(rsp[2:6])) != len(rsp) {
		t.Fatalf("incomplete NV_ChangeAuth response: %x", rsp)
	}
	rc := binary.BigEndian.Uint32(rsp[6:10])
	if rc != 0 || !validate {
		return rc
	}
	if tpm2.TPMST(binary.BigEndian.Uint16(rsp[0:2])) != tpm2.TPMSTSessions || len(rsp) < 14 {
		t.Fatalf("NV_ChangeAuth response has no session area: %x", rsp)
	}
	if paramSize := int(binary.BigEndian.Uint32(rsp[10:14])); paramSize != 0 || 14+paramSize > len(rsp) {
		t.Fatalf("NV_ChangeAuth response parameters = %d: %x", paramSize, rsp)
	}
	reply, err := tpm2.Unmarshal[tpm2.TPMSAuthResponse](rsp[14:])
	if err != nil {
		t.Fatalf("unmarshal NV_ChangeAuth response auth: %v", err)
	}
	if err := sess.Validate(tpm2.TPMRCSuccess, tpm2.TPMCCNVChangeAuth, nil, names, 0, reply); err != nil {
		t.Fatalf("NV_ChangeAuth response authorization: %v", err)
	}
	return 0
}

func nvAuthNormalizationDefine(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, auth, policy []byte, attrs tpm2.TPMANV, dataSize int) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: append([]byte(nil), policy...)},
		Attributes: attrs,
		DataSize:   uint16(dataSize),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		Auth:       tpm2.TPM2BAuth{Buffer: auth},
		PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func nvAuthNormalizationWrite(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, data []byte) tpm2.NamedHandle {
	t.Helper()
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write(0x%x): %v", uint32(named.Handle), err)
	}
	rsp, err := (tpm2.NVReadPublic{NVIndex: named.Handle}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic after write(0x%x): %v", uint32(named.Handle), err)
	}
	return tpm2.NamedHandle{Handle: named.Handle, Name: rsp.NVName}
}

func nvAuthNormalizationRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, auth []byte, size int, wantData []byte, wantErr error) {
	t.Helper()
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: named.Handle, Name: named.Name, Auth: tpm2.PasswordAuth(auth)},
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(tr)
	if !errors.Is(err, wantErr) {
		t.Fatalf("NV_Read(0x%x) with auth %x: %v, want %v", uint32(named.Handle), auth, err, wantErr)
	}
	if err == nil && !bytes.Equal(rsp.Data.Buffer, wantData) {
		t.Fatalf("NV_Read(0x%x) data = %q, want %q", uint32(named.Handle), rsp.Data.Buffer, wantData)
	}
}

func nvAuthNormalizationErrCode(t *testing.T, err error) uint32 {
	t.Helper()
	if err == nil {
		return 0
	}
	var code tpm2.TPMRC
	if !errors.As(err, &code) {
		t.Fatalf("%v is not a TPM_RC", err)
	}
	return uint32(code)
}

func nvAuthNormalizationName(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle) []byte {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return append([]byte(nil), rsp.NVName.Buffer...)
}

func TestNVAuthNormalization(t *testing.T) {
	canonical := []byte{0x00, 0x4e, 0x00, 0x56, 0x7f}
	padded := make([]byte, 64)
	copy(padded, canonical)
	zero65 := make([]byte, 65)
	copy(zero65, canonical)
	oldCanonical := []byte{0x00, 0x6f, 0x00, 0x6c, 0x7e}
	plainAuth := []byte("plain-nv")
	payload := []byte("auth-normalization")

	for _, tc := range []struct {
		name    string
		profile Profile
	}{
		{"enrollment", DefaultProfile()},
		{"platform", DefaultProfile().WithPlatformCommands()},
	} {
		t.Run(tc.name+"/definition", func(t *testing.T) {
			s, err := openWithProfile(tc.profile, false, 0, WithSeed([]byte("nv-auth-normalization-"+tc.name)))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			tr := s.Transport()

			input := append([]byte(nil), padded...)
			named := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationPaddedIndex, input, nil, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
			input[0] = 0xaa
			named = nvAuthNormalizationWrite(t, tr, named, payload)
			n := s.device.nv.lookup(nvAuthNormalizationPaddedIndex)
			if n == nil || !bytes.Equal(n.Auth, canonical) || len(n.Auth) != len(canonical) {
				t.Fatalf("stored canonical auth = %x, want %x", n.Auth, canonical)
			}
			if got := s.device.da.FailureCount; got != 0 {
				t.Fatalf("failedTries before canonical read = %d, want 0", got)
			}
			nvAuthNormalizationRead(t, tr, named, canonical, len(payload), payload, nil)
			nvAuthNormalizationRead(t, tr, named, padded, len(payload), payload, nil)
			if got := s.device.da.FailureCount; got != 0 {
				t.Fatalf("canonical or padded read incremented failedTries to %d", got)
			}

			// Trailing zeros alone describe the empty credential.
			empty := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationEmptyIndex, make([]byte, 12), nil, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
			empty = nvAuthNormalizationWrite(t, tr, empty, payload)
			if got := s.device.nv.lookup(nvAuthNormalizationEmptyIndex).Auth; len(got) != 0 {
				t.Fatalf("stored empty auth = %x, want empty", got)
			}
			nvAuthNormalizationRead(t, tr, empty, nil, len(payload), payload, nil)
			if got := s.device.da.FailureCount; got != 0 {
				t.Fatalf("empty credential read incremented failedTries to %d", got)
			}

			// An ordinary unpadded value remains unchanged.
			plain := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationPlainIndex, plainAuth, nil, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
			plain = nvAuthNormalizationWrite(t, tr, plain, payload)
			if got := s.device.nv.lookup(nvAuthNormalizationPlainIndex).Auth; !bytes.Equal(got, plainAuth) {
				t.Fatalf("stored plain auth = %x, want %x", got, plainAuth)
			}
			nvAuthNormalizationRead(t, tr, plain, plainAuth, len(payload), payload, nil)
			if got := s.device.da.FailureCount; got != 0 {
				t.Fatalf("plain credential read incremented failedTries to %d", got)
			}

			// A nonzero value over the SHA-256 NameAlg size is refused at parameter 1.
			over := make([]byte, 33)
			for i := range over {
				over[i] = 0x5a
			}
			pub := tpm2.TPMSNVPublic{
				NVIndex:    tpm2.TPMIRHNVIndex(nvAuthNormalizationRejectedIndex),
				NameAlg:    tpm2.TPMAlgSHA256,
				Attributes: tpm2.TPMANV{OwnerWrite: true, AuthRead: true},
				DataSize:   uint16(len(payload)),
			}
			wantSize1 := uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8)
			for _, raw := range [][]byte{over, zero65} {
				_, err = (tpm2.NVDefineSpace{
					AuthHandle: tpm2.TPMRHOwner,
					Auth:       tpm2.TPM2BAuth{Buffer: raw},
					PublicInfo: tpm2.New2B(pub),
				}).Execute(tr)
				if got := nvAuthNormalizationErrCode(t, err); got != wantSize1 {
					t.Fatalf("NV_DefineSpace auth len %d rc = 0x%x, want 0x%x", len(raw), got, wantSize1)
				}
				if s.device.nv.lookup(nvAuthNormalizationRejectedIndex) != nil {
					t.Fatalf("refused definition auth len %d allocated an index", len(raw))
				}
			}
		})
	}

	t.Run("platform/rotation", func(t *testing.T) {
		profile := DefaultProfile().WithPlatformCommands()
		path := filepath.Join(t.TempDir(), "nv-auth-normalization.state")
		s, err := openWithProfile(profile, false, 0,
			WithSeed([]byte("nv-auth-normalization-rotation")), WithStatePath(path))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		tr := s.Transport()
		policy := nvAuthNormalizationChangeAuthPolicy(t)

		named := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationRotationIndex, oldCanonical, policy, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
		named = nvAuthNormalizationWrite(t, tr, named, payload)
		nameBefore := nvAuthNormalizationName(t, tr, nvAuthNormalizationRotationIndex)
		nvAuthNormalizationRead(t, tr, named, oldCanonical, len(payload), payload, nil)
		if got := s.device.da.FailureCount; got != 0 {
			t.Fatalf("failedTries before rotation = %d, want 0", got)
		}

		// A nonzero value over the NameAlg size or a raw value over the TPM2B
		// limit is refused before changing auth, data, Name or DA counts.
		over := make([]byte, 33)
		for i := range over {
			over[i] = 0x5a
		}
		wantSize1 := uint32(tpm2.TPMRCSize) | 0x40 | (1 << 8)
		for _, raw := range [][]byte{over, zero65} {
			badSess, closeBad := nvAuthNormalizationPolicy(t, tr, oldCanonical, oldCanonical)
			rc := nvAuthNormalizationRawChangeAuth(t, tr, badSess, nvAuthNormalizationRotationIndex, nameBefore, raw, false)
			closeBad()
			if rc != wantSize1 {
				t.Fatalf("NV_ChangeAuth auth len %d rc = 0x%x, want 0x%x", len(raw), rc, wantSize1)
			}
			if got := s.device.da.FailureCount; got != 0 {
				t.Fatalf("refused rotation auth len %d changed failedTries to %d", len(raw), got)
			}
			if got := s.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth; !bytes.Equal(got, oldCanonical) {
				t.Fatalf("refused rotation auth len %d changed auth to %x", len(raw), got)
			}
			nvAuthNormalizationRead(t, tr, named, oldCanonical, len(payload), payload, nil)
			if got := nvAuthNormalizationName(t, tr, nvAuthNormalizationRotationIndex); !bytes.Equal(got, nameBefore) {
				t.Fatalf("refused rotation auth len %d changed Name to %x, want %x", len(raw), got, nameBefore)
			}
		}

		// Rotate to the same padded value used for definition. The response
		// HMAC is checked with the canonical new credential.
		sess, closeSess := nvAuthNormalizationPolicy(t, tr, oldCanonical, canonical)
		if rc := nvAuthNormalizationRawChangeAuth(t, tr, sess, nvAuthNormalizationRotationIndex, nameBefore, padded, true); rc != 0 {
			closeSess()
			t.Fatalf("padded NV_ChangeAuth rc = 0x%x, want success", rc)
		}
		closeSess()
		if got := s.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth; !bytes.Equal(got, canonical) || len(got) != len(canonical) {
			t.Fatalf("rotated auth = %x, want %x", got, canonical)
		}
		if got := s.device.da.FailureCount; got != 0 {
			t.Fatalf("rotation changed failedTries to %d", got)
		}
		if got := nvAuthNormalizationName(t, tr, nvAuthNormalizationRotationIndex); !bytes.Equal(got, nameBefore) {
			t.Fatalf("rotation changed Name to %x, want %x", got, nameBefore)
		}
		nvAuthNormalizationRead(t, tr, named, canonical, len(payload), payload, nil)
		nvAuthNormalizationRead(t, tr, named, padded, len(payload), payload, nil)
		if got := s.device.da.FailureCount; got != 0 {
			t.Fatalf("canonical or padded read after rotation incremented failedTries to %d", got)
		}

		// Ordinary unpadded rotation control via the same policy path.
		controlOld := []byte("old00")
		controlNew := []byte("plain")
		control := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationControlIndex, controlOld, policy, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
		control = nvAuthNormalizationWrite(t, tr, control, payload)
		controlName := nvAuthNormalizationName(t, tr, nvAuthNormalizationControlIndex)
		controlSess, closeControl := nvAuthNormalizationPolicy(t, tr, controlOld, controlNew)
		if rc := nvAuthNormalizationRawChangeAuth(t, tr, controlSess, nvAuthNormalizationControlIndex, controlName, controlNew, true); rc != 0 {
			closeControl()
			t.Fatalf("plain NV_ChangeAuth rc = 0x%x, want success", rc)
		}
		closeControl()
		if got := s.device.da.FailureCount; got != 0 {
			t.Fatalf("plain rotation changed failedTries to %d", got)
		}
		if got := nvAuthNormalizationName(t, tr, nvAuthNormalizationControlIndex); !bytes.Equal(got, controlName) {
			t.Fatalf("plain rotation changed Name to %x, want %x", got, controlName)
		}
		nvAuthNormalizationRead(t, tr, control, controlNew, len(payload), payload, nil)

		// Save the host state file through Close and reopen it after rotation.
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		re, err := openWithProfile(profile, false, 0, WithStatePath(path))
		if err != nil {
			t.Fatalf("reopen saved image: %v", err)
		}
		t.Cleanup(func() { _ = re.Close() })
		reTR := re.Transport()
		if got := re.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth; !bytes.Equal(got, canonical) || len(got) != len(canonical) {
			t.Fatalf("reopened auth = %x, want %x", got, canonical)
		}
		if got := nvAuthNormalizationName(t, reTR, nvAuthNormalizationRotationIndex); !bytes.Equal(got, nameBefore) {
			t.Fatalf("reopened Name = %x, want %x", got, nameBefore)
		}
		nvAuthNormalizationRead(t, reTR, named, canonical, len(payload), payload, nil)
		nvAuthNormalizationRead(t, reTR, named, padded, len(payload), payload, nil)
		if got := re.device.da.FailureCount; got != 0 {
			t.Fatalf("reopened canonical or padded read incremented failedTries to %d", got)
		}

		// The old credential no longer authorizes the rotated index.
		nvAuthNormalizationRead(t, reTR, named, oldCanonical, len(payload), nil, tpm2.TPMRCAuthFail)
	})

	t.Run("platform/legacy-stored-auth", func(t *testing.T) {
		profile := DefaultProfile().WithPlatformCommands()
		path := filepath.Join(t.TempDir(), "nv-auth-normalization-legacy.state")
		s, err := openWithProfile(profile, false, 0,
			WithSeed([]byte("nv-auth-normalization-legacy")), WithStatePath(path))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		tr := s.Transport()

		named := nvAuthNormalizationDefine(t, tr, nvAuthNormalizationRotationIndex, canonical, nil, tpm2.TPMANV{OwnerWrite: true, AuthRead: true}, len(payload))
		named = nvAuthNormalizationWrite(t, tr, named, payload)
		// Simulate an older saved area preserving the raw trailing-zero value.
		s.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth = append([]byte(nil), padded...)
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		re, err := openWithProfile(profile, false, 0, WithStatePath(path))
		if err != nil {
			t.Fatalf("reopen legacy image: %v", err)
		}
		t.Cleanup(func() { _ = re.Close() })
		reTR := re.Transport()

		if got := re.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth; !bytes.Equal(got, padded) || len(got) != len(padded) {
			t.Fatalf("reopened legacy auth = %x, want stored %x", got, padded)
		}
		nvAuthNormalizationRead(t, reTR, named, canonical, len(payload), payload, nil)
		nvAuthNormalizationRead(t, reTR, named, padded, len(payload), payload, nil)
		if got := re.device.da.FailureCount; got != 0 {
			t.Fatalf("legacy canonical or padded read incremented failedTries to %d", got)
		}
		if got := re.device.nv.lookup(nvAuthNormalizationRotationIndex).Auth; !bytes.Equal(got, padded) || len(got) != len(padded) {
			t.Fatalf("legacy reads mutated stored auth = %x, want %x", got, padded)
		}
	})
}
