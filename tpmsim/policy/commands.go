// Package policy sends policy assertions and PCR authorization commands
// over a go-tpm transport. Session handles belong to the caller.
package policy

import (
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	CCPolicyCapability = wire.CCPolicyCapability
	CCPolicyParameters = wire.CCPolicyParameters
)

// Capability compares operand with bytes of one marshaled property.
// For TPM properties, offset 4 skips the identifier and selects the value.
func Capability(tr transport.TPM, session tpm2.TPMHandle, capability tpm2.TPMCap, property uint32, offset uint16, op tpm2.TPMEO, operand []byte) error {
	var tail wire.Writer
	tail.U16(offset)
	tail.U16(uint16(op))
	tail.U32(uint32(capability))
	tail.U32(property)
	return send(tr, CCPolicyCapability, session, nil, operand, tail.Bytes())
}

// Parameters restricts later use to H(command code || transmitted parameters).
// Use the policy session's hash algorithm. Exclude handles, Names and framing.
func Parameters(tr transport.TPM, session tpm2.TPMHandle, pHash []byte) error {
	return send(tr, CCPolicyParameters, session, nil, pHash, nil)
}

// SetPCRAuthPolicy installs the group policy using platform authorization.
// Pass TPMAlgNull and an empty digest to remove it. A nil session uses EmptyAuth.
func SetPCRAuthPolicy(tr transport.TPM, platform tpm2.Session, index tpm2.TPMHandle, hash tpm2.TPMAlgID, digest []byte) error {
	var tail wire.Writer
	tail.U16(uint16(hash))
	tail.U32(uint32(index))
	if platform == nil {
		platform = tpm2.PasswordAuth(nil)
	}
	return send(tr, tpm2.TPMCCPCRSetAuthPolicy, tpm2.TPMRHPlatform, platform, digest, tail.Bytes())
}

// SetPCRAuthValue changes the group's credential using the current PCR
// authorization. A nil session uses EmptyAuth.
func SetPCRAuthValue(tr transport.TPM, index tpm2.TPMHandle, current tpm2.Session, next []byte) error {
	if current == nil {
		current = tpm2.PasswordAuth(nil)
	}
	return send(tr, tpm2.TPMCCPCRSetAuthValue, index, current, next, nil)
}

func send(tr transport.TPM, cc tpm2.TPMCC, h tpm2.TPMHandle, auth tpm2.Session, field, tail []byte) error {
	if len(field) > 65535 {
		return errors.New("policy: field exceeds TPM2B size")
	}
	var params wire.Writer
	params.TPM2B(field)
	params.Raw(tail)
	name := h.KnownName()
	if name == nil {
		return errors.New("policy: expected a PCR, session or hierarchy handle")
	}
	out, err := client.Single(tr, cc, tpm2.NamedHandle{Handle: h, Name: *name}, auth, params.Bytes())
	if err != nil {
		return err
	}
	if len(out) != 0 {
		return errors.New("policy: unexpected response parameters")
	}
	return nil
}
