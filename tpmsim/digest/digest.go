// Package digest sends the v185 digest commands for fixed-scheme RSA and
// ECDSA keys. Their context is empty. The digest itself is parameter two
// and is never encrypted by first-parameter protection.
package digest

import (
	"bytes"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Command and ticket selectors from Library Part 2, Tables 12 and 21.
const (
	CCVerifyDigestSignature tpm2.TPMCC = 0x1a5
	CCSignDigest            tpm2.TPMCC = 0x1a6
	STDigestVerified        tpm2.TPMST = 0x8027
)

// Ticket is the digest variant of TPMT_TK_VERIFIED. Hash identifies the
// signature hash, which can differ from the signing key's Name algorithm.
type Ticket struct {
	Hierarchy tpm2.TPMHandle
	Hash      tpm2.TPMAlgID
	HMAC      []byte
}

var (
	errSize      = errors.New("digest: input exceeds TPM2B limit")
	errSignature = errors.New("digest: malformed or unsupported signature")
)

// The selector and its union must agree before the typed signature can be marshaled.
func signatureHash(sig tpm2.TPMTSignature) (tpm2.TPMAlgID, error) {
	var rs *tpm2.TPMSSignatureRSA
	var err error
	switch sig.SigAlg {
	case tpm2.TPMAlgRSASSA:
		rs, err = sig.Signature.RSASSA()
	case tpm2.TPMAlgRSAPSS:
		rs, err = sig.Signature.RSAPSS()
	case tpm2.TPMAlgECDSA:
		ec, err := sig.Signature.ECDSA()
		if err != nil || ec == nil || len(ec.SignatureR.Buffer) > 66 || len(ec.SignatureS.Buffer) > 66 {
			return 0, errSignature
		}
		return ec.Hash, nil
	default:
		return 0, errSignature
	}
	if err != nil || rs == nil || len(rs.Sig.Buffer) > 512 {
		return 0, errSignature
	}
	return rs.Hash, nil
}

// Sign signs a precomputed digest. A nil session uses an empty password.
// Pass the Hash or SequenceComplete ticket for a restricted key, or nil
// for an unrestricted key with no ticket.
func Sign(t transport.TPM, key tpm2.NamedHandle, session tpm2.Session, sum []byte, validation *tpm2.TPMTTKHashCheck) (*tpm2.TPMTSignature, error) {
	if session == nil {
		session = tpm2.PasswordAuth(nil)
	}
	if validation == nil {
		validation = &tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull}
	}
	if len(sum) > 64 || len(validation.Digest.Buffer) > 64 {
		return nil, errSize
	}
	var w wire.Writer
	w.TPM2B(nil)
	w.TPM2B(sum)
	w.Raw(tpm2.Marshal(*validation))
	raw, err := client.Single(t, CCSignDigest, key, session, w.Bytes())
	if err != nil {
		return nil, err
	}
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](raw)
	if err != nil {
		return nil, errSignature
	}
	if _, err := signatureHash(*sig); err != nil || !bytes.Equal(raw, tpm2.Marshal(*sig)) {
		return nil, errSignature
	}
	return sig, nil
}

// Verify returns a hierarchy-scoped verification ticket. A NULL hierarchy
// can verify a signature but cannot authorize a policy.
func Verify(t transport.TPM, key tpm2.NamedHandle, sum []byte, sig tpm2.TPMTSignature) (Ticket, error) {
	if len(sum) > 64 {
		return Ticket{}, errSize
	}
	hash, err := signatureHash(sig)
	if err != nil {
		return Ticket{}, err
	}
	var w wire.Writer
	w.TPM2B(nil)
	w.TPM2B(sum)
	w.Raw(tpm2.Marshal(sig))
	raw, err := client.Single(t, CCVerifyDigestSignature, key, nil, w.Bytes())
	if err != nil {
		return Ticket{}, err
	}
	r := wire.NewReader(raw)
	tag := tpm2.TPMST(r.U16())
	ticket := Ticket{Hierarchy: tpm2.TPMHandle(r.U32()), Hash: tpm2.TPMAlgID(r.U16()), HMAC: r.TPM2B()}
	if r.Err() != nil || r.Remaining() != 0 || tag != STDigestVerified || ticket.Hash != hash || len(ticket.HMAC) > 64 || (ticket.Hierarchy == tpm2.TPMRHNull) != (len(ticket.HMAC) == 0) {
		return Ticket{}, errors.New("digest: malformed verification ticket")
	}
	return ticket, nil
}

// Authorize submits this ticket to PolicyAuthorize on its issuing TPM.
func (ticket Ticket) Authorize(t transport.TPM, policy tpm2.TPMHandle, approved, ref []byte, name tpm2.TPM2BName) error {
	if len(approved) > 64 || len(ref) > 64 || len(name.Buffer) > 66 || len(ticket.HMAC) > 64 {
		return errSize
	}
	var w wire.Writer
	w.TPM2B(approved)
	w.TPM2B(ref)
	w.TPM2B(name.Buffer)
	w.U16(uint16(STDigestVerified))
	w.U32(uint32(ticket.Hierarchy))
	w.U16(uint16(ticket.Hash))
	w.TPM2B(ticket.HMAC)
	raw, err := client.Single(t, tpm2.TPMCCPolicyAuthorize, tpm2.NamedHandle{Handle: policy}, nil, w.Bytes())
	if err == nil && len(raw) != 0 {
		return errors.New("digest: unexpected PolicyAuthorize parameters")
	}
	return err
}
