package tpmsim

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// NULL has no persistent proof. Tickets use ticketProof. Context binding
// supplies its own reset state.
func (p *hierarchyProofs) forHierarchy(h tpm2.TPMHandle) []byte {
	switch h {
	case tpm2.TPMRHEndorsement:
		return p.Endorsement
	case tpm2.TPMRHOwner:
		return p.Owner
	case tpm2.TPMRHPlatform:
		return p.Platform
	}
	return nil
}

// ticketProof keys every ticket MAC. The NULL proof is random and lasts until
// reset, so a NULL ticket can only come from this device in the same epoch.
func (s *TPM) ticketProof(h tpm2.TPMHandle) []byte {
	if h == tpm2.TPMRHNull {
		return s.startup.nullProof[:]
	}
	return s.device.proofs.forHierarchy(h)
}

func isGeneratedPrefix(data []byte) bool {
	return len(data) >= 4 && binary.BigEndian.Uint32(data) == uint32(tpm2.TPMGeneratedValue)
}

func (s *TPM) writeHashCheck(w *wire.Writer, hier tpm2.TPMHandle, alg tpm2.TPMAlgID, sum []byte) {
	w.U16(uint16(tpm2.TPMSTHashCheck))
	w.U32(uint32(hier))
	var mac []byte
	if hier != tpm2.TPMRHNull {
		mac = s.hashCheckMAC(hier, alg, sum)
	}
	w.TPM2B(mac)
}

// Part 1 §11.5. Check the ticket issuer at use time. It can differ
// from the hierarchy of the key doing the signing.
func (s *TPM) validHashCheck(hier tpm2.TPMHandle, alg tpm2.TPMAlgID, sum, mac []byte) bool {
	if hier == tpm2.TPMRHNull || !s.startup.hier.enabled(hier) {
		return false
	}
	return hmac.Equal(mac, s.hashCheckMAC(hier, alg, sum))
}

// hashCheckMAC covers the digest including its TPM2B length prefix.
func (s *TPM) hashCheckMAC(hier tpm2.TPMHandle, hashAlg tpm2.TPMAlgID, digest []byte) []byte {
	mac := hmac.New(sha512.New, s.ticketProof(hier))
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(tpm2.TPMSTHashCheck))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(hashAlg))
	mac.Write(hdr[:])
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(digest)))
	mac.Write(size[:])
	mac.Write(digest)
	return mac.Sum(nil)
}

// creationMAC covers the raw Name and creation hash without TPM2B lengths.
func (s *TPM) creationMAC(hier tpm2.TPMHandle, name, creationHash []byte) []byte {
	mac := hmac.New(sha512.New, s.ticketProof(hier))
	mac.Write(binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTCreation)))
	mac.Write(name)
	mac.Write(creationHash)
	return mac.Sum(nil)
}

// Part 2 §10.6.5 binds the signature hash after the raw Name only for
// digest tickets. Legacy verified tickets carry no metadata.
func (s *TPM) verificationMAC(tag tpm2.TPMST, h tpm2.TPMHandle, digest, name []byte, hash tpm2.TPMAlgID) []byte {
	mac := hmac.New(sha512.New, s.ticketProof(h))
	mac.Write(binary.BigEndian.AppendUint16(nil, uint16(tag)))
	mac.Write(digest)
	mac.Write(name)
	if tag == wire.STDigestVerified {
		mac.Write(binary.BigEndian.AppendUint16(nil, uint16(hash)))
	}
	return mac.Sum(nil)
}

// TPMT_TK_VERIFIED, Part 2 §10.6.5. Only the digest variant carries a hash.
type verificationTicket struct {
	tag       tpm2.TPMST
	hierarchy tpm2.TPMHandle
	hash      tpmalg.Hash
	mac       []byte
}

func readVerifiedTicket(r *wire.Reader, digestEnabled bool) (verificationTicket, error) {
	ticket := verificationTicket{tag: tpm2.TPMST(r.U16())}
	if r.Err() != nil {
		return ticket, r.Err()
	}
	if ticket.tag != tpm2.TPMSTVerified && !(digestEnabled && ticket.tag == wire.STDigestVerified) {
		return ticket, wire.ParamError(tpm2.TPMRCTag, 4)
	}
	ticket.hierarchy = r.Handle()
	if r.Err() != nil {
		return ticket, r.Err()
	}
	if !wire.IsBaseHierarchy(ticket.hierarchy) {
		return ticket, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	if ticket.tag == wire.STDigestVerified && !r.ShortNullTicket(ticket.hierarchy) {
		alg := tpm2.TPMAlgID(r.U16())
		if r.Err() != nil {
			return ticket, r.Err()
		}
		var ok bool
		ticket.hash, ok = tpmalg.LookupHash(alg)
		if !ok {
			return ticket, wire.ParamError(tpm2.TPMRCHash, 4)
		}
	}
	var err error
	ticket.mac, err = r.BoundedTPM2B(maxDigestSize, 4)
	if err == nil && ticket.tag == wire.STDigestVerified && ticket.hierarchy == tpm2.TPMRHNull && len(ticket.mac) != 0 {
		return ticket, wire.ParamError(tpm2.TPMRCSize, 4)
	}
	return ticket, err
}

// Part 3 §23.16.2. Legacy verification uses the Name algorithm. A digest
// ticket binds the signing hash instead. A NULL ticket proves no approval.
func (s *TPM) validVerificationTicket(ticket verificationTicket, nameHash tpmalg.Hash, approved, ref, keyName []byte) bool {
	if ticket.hierarchy == tpm2.TPMRHNull || !s.startup.hier.enabled(ticket.hierarchy) {
		return false
	}
	h := nameHash
	if ticket.tag == wire.STDigestVerified {
		h = ticket.hash
	}
	digest := h.Digest(concat(approved, ref))
	want := s.verificationMAC(ticket.tag, ticket.hierarchy, digest, keyName, ticket.hash.ID)
	return hmac.Equal(ticket.mac, want)
}
