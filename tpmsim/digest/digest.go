// Package digest sends the v185 digest commands for fixed-scheme RSA and
// ECDSA keys. Their context is empty. The digest itself is parameter two
// and is never encrypted by first-parameter protection.
package digest

import (
	"bytes"
	"errors"
	"runtime"

	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Command and ticket selectors from Library Part 2, Tables 12 and 21.
const (
	CCVerifyDigestSignature = wire.CCVerifyDigestSignature
	CCSignDigest            = wire.CCSignDigest
	STDigestVerified        = wire.STDigestVerified
)

// Ticket is the digest variant of TPMT_TK_VERIFIED. Hash identifies the
// signature hash, which can differ from the signing key's Name algorithm.
// Hash is zero when a NULL ticket omitted the metadata. Authorize preserves
// the received form. Neither form of NULL ticket grants policy authority.
type Ticket struct {
	Hierarchy tpm2.TPMHandle
	Hash      tpm2.TPMAlgID
	HMAC      []byte
}

var (
	errSize      = errors.New("digest: input exceeds TPM2B limit")
	errSignature = errors.New("digest: malformed or unsupported signature")
	errTicket    = errors.New("digest: malformed verification ticket")
)

// Part 2, Table 59. A peer can issue tickets under firmware- or SVN-limited
// hierarchies. The four SVN ranges are contiguous, from OWNER through NULL.
func ticketHierarchy(h tpm2.TPMHandle) bool {
	switch h {
	case tpm2.TPMRHFWOwner, tpm2.TPMRHFWEndorsement, tpm2.TPMRHFWPlatform, tpm2.TPMRHFWNull:
		return true
	}
	return wire.IsBaseHierarchy(h) || (h >= 0x40010000 && h <= 0x4004ffff)
}

// Part 2, Table 77. A signature requires a non-NULL TPMI_ALG_HASH.
// The client only transports the selector. The peer chooses its hash support.
func signatureHashID(alg tpm2.TPMAlgID) bool {
	switch alg {
	case tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512,
		tpm2.TPMAlgSHA256192, tpm2.TPMAlgSM3256,
		tpm2.TPMAlgSHA3256, tpm2.TPMAlgSHA3384, tpm2.TPMAlgSHA3512,
		tpm2.TPMAlgSHAKE256192, tpm2.TPMAlgSHAKE256256, tpm2.TPMAlgSHAKE256512:
		return true
	}
	return false
}

// The selector and its union must agree before the typed signature can be marshaled.
func signatureHash(sig tpm2.TPMTSignature) (hash tpm2.TPMAlgID, err error) {
	// A caller can pair a valid selector with a different concrete union
	// member. Limit recovery to failed type assertions in go-tpm accessors.
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(*runtime.TypeAssertionError); !ok {
				panic(v)
			}
			hash, err = 0, errSignature
		}
	}()
	var rs *tpm2.TPMSSignatureRSA
	switch sig.SigAlg {
	case tpm2.TPMAlgRSASSA:
		rs, err = sig.Signature.RSASSA()
	case tpm2.TPMAlgRSAPSS:
		rs, err = sig.Signature.RSAPSS()
	case tpm2.TPMAlgECDSA:
		ec, err := sig.Signature.ECDSA()
		if err != nil || ec == nil || !signatureHashID(ec.Hash) || len(ec.SignatureR.Buffer) > 66 || len(ec.SignatureS.Buffer) > 66 {
			return 0, errSignature
		}
		return ec.Hash, nil
	default:
		return 0, errSignature
	}
	if err != nil || rs == nil || !signatureHashID(rs.Hash) || len(rs.Sig.Buffer) > 512 {
		return 0, errSignature
	}
	return rs.Hash, nil
}

func (ticket Ticket) valid() bool {
	if !ticketHierarchy(ticket.Hierarchy) {
		return false
	}
	if ticket.Hierarchy == tpm2.TPMRHNull {
		return len(ticket.HMAC) == 0 && (ticket.Hash == 0 || signatureHashID(ticket.Hash))
	}
	return signatureHashID(ticket.Hash) && len(ticket.HMAC) > 0 && len(ticket.HMAC) <= wire.MaxDigestSize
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
	if tpm2.TPMST(r.U16()) != STDigestVerified {
		return Ticket{}, errTicket
	}
	ticket := Ticket{Hierarchy: r.Handle()}
	if !r.ShortNullTicket(ticket.Hierarchy) {
		ticket.Hash = tpm2.TPMAlgID(r.U16())
		if ticket.Hash == 0 || ticket.Hash != hash {
			return Ticket{}, errTicket
		}
	}
	ticket.HMAC = r.TPM2B()
	if r.Err() != nil || r.Remaining() != 0 || !ticket.valid() {
		return Ticket{}, errTicket
	}
	return ticket, nil
}

// Authorize submits this ticket to PolicyAuthorize on its issuing TPM.
func (ticket Ticket) Authorize(t transport.TPM, policy tpm2.TPMHandle, approved, ref []byte, name tpm2.TPM2BName) error {
	if len(approved) > 64 || len(ref) > 64 || len(name.Buffer) > 66 || len(ticket.HMAC) > 64 {
		return errSize
	}
	if !ticket.valid() {
		return errTicket
	}
	var w wire.Writer
	w.TPM2B(approved)
	w.TPM2B(ref)
	w.TPM2B(name.Buffer)
	w.U16(uint16(STDigestVerified))
	w.U32(uint32(ticket.Hierarchy))
	if ticket.Hash != 0 {
		w.U16(uint16(ticket.Hash))
	}
	w.TPM2B(ticket.HMAC)
	raw, err := client.Single(t, tpm2.TPMCCPolicyAuthorize, tpm2.NamedHandle{Handle: policy}, nil, w.Bytes())
	if err == nil && len(raw) != 0 {
		return errors.New("digest: unexpected PolicyAuthorize parameters")
	}
	return err
}
