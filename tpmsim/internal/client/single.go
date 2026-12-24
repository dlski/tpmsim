// Package client adapts sessions for commands outside go-tpm's typed executor.
package client

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

var errResponse = errors.New("tpmsim: malformed TPM response")

// Single executes a one-handle command with no response handles. Parameter
// protection applies to the first TPM2B only. The caller owns params.
func Single(t transport.TPM, cc tpm2.TPMCC, key tpm2.NamedHandle, s tpm2.Session, params []byte) ([]byte, error) {
	var sessions []tpm2.Session
	if s != nil {
		sessions = []tpm2.Session{s}
	}
	return exchange(t, cc, []tpm2.NamedHandle{key}, sessions, params)
}

// NVCertify authorizes the signer and the read authority in handle order.
// The index contributes a third Name to cpHash, even for an index-authorized read.
func NVCertify(t transport.TPM, signer, reader tpm2.AuthHandle, index tpm2.NamedHandle, params []byte) ([]byte, error) {
	signerName, readerName := signer.KnownName(), reader.KnownName()
	if signer.Auth == nil || reader.Auth == nil || signerName == nil || readerName == nil || len(index.Name.Buffer) == 0 {
		return nil, errors.New("tpmsim: NV_Certify requires both authorizations and all three Names")
	}
	if reader.Auth.IsEncryption() || reader.Auth.IsDecryption() {
		return nil, errors.New("tpmsim: use the signer session for parameter protection")
	}
	handles := []tpm2.NamedHandle{
		{Handle: signer.Handle, Name: *signerName},
		{Handle: reader.Handle, Name: *readerName},
		index,
	}
	return exchange(t, tpm2.TPMCCNVCertify, handles, []tpm2.Session{signer.Auth, reader.Auth}, params)
}

// Only the first session can protect parameters, so no additional protection
// nonces enter its authorization. These commands return no handles.
func exchange(t transport.TPM, cc tpm2.TPMCC, handles []tpm2.NamedHandle, sessions []tpm2.Session, params []byte) (out []byte, err error) {
	tag := tpm2.TPMSTNoSessions
	names := make([]tpm2.TPM2BName, len(handles))
	var body wire.Writer
	for i, h := range handles {
		names[i] = h.Name
		body.U32(uint32(h.Handle))
	}
	for _, s := range sessions {
		if err = s.Init(t); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				_ = s.CleanupFailure(t)
			}
		}()
		if err = s.NewNonceCaller(); err != nil {
			return nil, err
		}
	}
	if len(sessions) > 0 {
		tag = tpm2.TPMSTSessions
		if sessions[0].IsDecryption() {
			if err = encryptFirst(sessions[0], params); err != nil {
				return nil, err
			}
		}
		var area wire.Writer
		for i, s := range sessions {
			auth, err := s.Authorize(cc, params, nil, names, i)
			if err != nil {
				return nil, err
			}
			area.Raw(tpm2.Marshal(*auth))
		}
		body.U32(uint32(len(area.Bytes())))
		body.Raw(area.Bytes())
	}
	body.Raw(params)
	var cmd wire.Writer
	cmd.U16(uint16(tag))
	cmd.U32(uint32(10 + len(body.Bytes())))
	cmd.U32(uint32(cc))
	cmd.Raw(body.Bytes())
	raw, err := t.Send(cmd.Bytes())
	if err != nil {
		return nil, err
	}
	return responseParameters(raw, tag, cc, names, sessions)
}

func responseParameters(raw []byte, tag tpm2.TPMST, cc tpm2.TPMCC, names []tpm2.TPM2BName, sessions []tpm2.Session) ([]byte, error) {
	if len(raw) < 10 || int(binary.BigEndian.Uint32(raw[2:])) != len(raw) {
		return nil, errResponse
	}
	if rc := tpm2.TPMRC(binary.BigEndian.Uint32(raw[6:])); rc != 0 {
		return nil, rc
	}
	if binary.BigEndian.Uint16(raw) != uint16(tag) {
		return nil, errResponse
	}
	response := bytes.Clone(raw[10:])
	if len(sessions) == 0 {
		return response, nil
	}
	r := wire.NewReader(response)
	response = r.Take(int(r.U32()))
	if r.Err() != nil {
		return nil, errResponse
	}
	for i, s := range sessions {
		auth, e := tpm2.Unmarshal[tpm2.TPMSAuthResponse](r.Rest())
		if e != nil {
			return nil, errResponse
		}
		encoded := tpm2.Marshal(*auth)
		if !bytes.Equal(encoded, r.Take(len(encoded))) {
			return nil, errResponse
		}
		if err := s.Validate(0, cc, response, names, i, auth); err != nil {
			return nil, err
		}
	}
	if r.Remaining() != 0 {
		return nil, errResponse
	}
	if s := sessions[0]; s.IsEncryption() {
		first, err := firstParameter(response)
		if err != nil {
			return nil, err
		}
		if err := s.Decrypt(first); err != nil {
			return nil, err
		}
	}
	return response, nil
}

func encryptFirst(s tpm2.Session, params []byte) error {
	first, err := firstParameter(params)
	if err != nil {
		return err
	}
	return s.Encrypt(first)
}

func firstParameter(params []byte) ([]byte, error) {
	r := wire.NewReader(params)
	b := r.TPM2B()
	if r.Err() != nil {
		return nil, errResponse
	}
	return b, nil
}
