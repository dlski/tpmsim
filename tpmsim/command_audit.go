package tpmsim

import (
	"encoding/binary"
	"slices"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// commandAuditState is the persistent command audit configuration. Counter
// advances on the first successful audited command of a new digest. Commands
// is sorted ascending and contains only commands enabled by the active profile.
type commandAuditState struct {
	Counter  uint64
	Alg      tpm2.TPMAlgID
	Commands []tpm2.TPMCC
}

// Older images without audit state inherit these defaults. Keep isDefault in
// sync when changing them.
func defaultCommandAudit() commandAuditState {
	return commandAuditState{Alg: tpm2.TPMAlgSHA512, Commands: []tpm2.TPMCC{tpm2.TPMCCSetCommandCodeAuditStatus}}
}

func (a *commandAuditState) isDefault() bool {
	return a.Counter == 0 && a.Alg == tpm2.TPMAlgSHA512 && len(a.Commands) == 1 && a.Commands[0] == tpm2.TPMCCSetCommandCodeAuditStatus
}

func (a *commandAuditState) valid(supported func(tpm2.TPMCC) bool) bool {
	if _, ok := tpmalg.LookupHash(a.Alg); !ok {
		return false
	}
	for i, cc := range a.Commands {
		if cc == tpm2.TPMCCShutdown || !supported(cc) || (i > 0 && cc <= a.Commands[i-1]) {
			return false
		}
	}
	return a.selected(tpm2.TPMCCSetCommandCodeAuditStatus)
}

func (a *commandAuditState) selected(cc tpm2.TPMCC) bool {
	_, found := slices.BinarySearch(a.Commands, cc)
	return found
}

// prepareCommandAudit captures Names and protected request bytes before
// the action can change either. Authorization-session audit is independent.
func (s *TPM) prepareCommandAudit(c *cmdCtx) error {
	audit := &s.device.commandAudit
	if !audit.selected(c.cc) {
		return nil
	}
	cp, ok := s.commandCPHash(c, audit.Alg)
	if !ok {
		return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported audit hash")
	}
	c.commandAuditCP = cp
	return nil
}

// commitCommandAudit implements Part 3 §21.1 on successful commands only.
// A signed report can clear the digest in the action. If selected, that
// same report is then the first entry of the next audit sequence.
func (s *TPM) commitCommandAudit(c *cmdCtx, response []byte) {
	if c.commandAuditCP == nil {
		return
	}
	a := &s.device.commandAudit
	old := s.startup.commandAuditDigest
	if len(old) == 0 {
		a.Counter++
		old = make([]byte, tpmalg.DigestSize(a.Alg))
	}
	// A pending cpHash requires the same supported algorithm for the
	// response.
	rp, _ := auditResponseHash(a.Alg, c.cc, response)
	s.startup.commandAuditDigest, _ = extendAuditDigest(a.Alg, old, c.commandAuditCP, rp)
}

// commandDigest covers the sorted command words without the TPML count.
func (a *commandAuditState) commandDigest() []byte {
	var codes []byte
	for _, cc := range a.Commands {
		codes = binary.BigEndian.AppendUint32(codes, uint32(cc))
	}
	return tpmalg.Digest(a.Alg, codes)
}

// A TPML_CC fits 254 four-byte codes in the 1024-byte capability buffer,
// with room for the capability selector and list count.
const maxCommandCodeList = (1024 - 8) / 4

func readCommandCodeList(r *wire.Reader, param int) ([]tpm2.TPMCC, error) {
	if r.Remaining() < 4 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	n := r.U32()
	if n > maxCommandCodeList {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	list := make([]tpm2.TPMCC, 0, n)
	for range n {
		if r.Remaining() < 4 {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
		}
		list = append(list, tpm2.TPMCC(r.U32()))
	}
	return list, nil
}

// update first adds supported commands, then removes clearList entries.
// The mandatory Set and prohibited Shutdown cannot be toggled.
func (a *commandAuditState) update(setList, clearList []tpm2.TPMCC, supported func(tpm2.TPMCC) bool) {
	for _, cc := range setList {
		if cc == tpm2.TPMCCShutdown || !supported(cc) {
			continue
		}
		if i, found := slices.BinarySearch(a.Commands, cc); !found {
			a.Commands = slices.Insert(a.Commands, i, cc)
		}
	}
	for _, cc := range clearList {
		if cc == tpm2.TPMCCSetCommandCodeAuditStatus {
			continue
		}
		if i, found := slices.BinarySearch(a.Commands, cc); found {
			a.Commands = slices.Delete(a.Commands, i, i+1)
		}
	}
}

// cmdSetCommandCodeAuditStatus implements TPM2_SetCommandCodeAuditStatus (Part 3 §21.2).
// Change the hash separately from the selection. For optional codes in both
// lists, the clear list wins.
func cmdSetCommandCodeAuditStatus(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := checkProvisioningHandle(c.handles[0]); err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() < 2 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	auditAlg := tpm2.TPMAlgID(c.p.U16())
	if _, ok := tpmalg.LookupHash(auditAlg); auditAlg != tpm2.TPMAlgNull && !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 1)
	}
	setList, err := readCommandCodeList(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	clearList, err := readCommandCodeList(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	a := &s.device.commandAudit
	if auditAlg != tpm2.TPMAlgNull && auditAlg != a.Alg {
		if len(setList) != 0 || len(clearList) != 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
		a.Alg = auditAlg
		s.startup.commandAuditDigest = nil
		c.commandAuditCP = nil // Part 3 §21.2 excludes an algorithm change.
	} else {
		a.update(setList, clearList, s.supportsCommand)
	}
	return nil, nil, nil
}

// cmdGetCommandAuditDigest implements TPM2_GetCommandAuditDigest (Part 3 §18.6).
// Only a successful signed report closes the current audit sequence.
func cmdGetCommandAuditDigest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHEndorsement {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	signer, err := attestExtraSigner(s, c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	qualifying, err := attestExtraRead2B(c.p, maxAttestExtraData, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := attestExtraParseScheme(c.p, 2, s.profile.families)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestExtraResolveScheme(signer, inScheme, 2)
	if err != nil {
		return nil, nil, err
	}
	a := &s.device.commandAudit
	var w wire.Writer
	s.attestExtraCommon(&w, tpm2.TPMSTAttestCommandAudit, signer, qualifying)
	w.U64(a.Counter)
	w.U16(uint16(a.Alg))
	w.TPM2B(s.startup.commandAuditDigest)
	w.TPM2B(a.commandDigest())
	out, err := s.signAttestation(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if signer != nil {
		if err := s.checkResponseSize(c, len(out)); err != nil {
			return nil, nil, err
		}
		s.startup.commandAuditDigest = nil
	}
	return nil, out, nil
}

// page returns the sorted audit command list from property.
func (a *commandAuditState) page(property, count uint32) ([]byte, bool) {
	codes := a.Commands
	i, _ := slices.BinarySearch(codes, tpm2.TPMCC(property))
	page := codes[i:]
	more := uint32(len(page)) > count
	if more {
		page = page[:count]
	}
	var w wire.Writer
	w.U32(uint32(len(page)))
	for _, cc := range page {
		w.U32(uint32(cc))
	}
	return w.Bytes(), more
}
