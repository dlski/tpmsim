package tpmsim

import (
	"io"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdClear implements TPM2_Clear (Part 3 §24.6).
// End ownership while preserving endorsement identity, platform resources and measurements.
func cmdClear(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if auth := c.handles[0]; auth != tpm2.TPMRHPlatform && auth != tpm2.TPMRHLockout {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if s.device.hier.clearDisabled() {
		return nil, nil, wire.Errorf(tpm2.TPMRCDisabled, "tpmsim: Clear is disabled")
	}

	// Draw all replacements before changing the hierarchy. A failed draw
	// must leave the old seed and proofs together.
	d := &s.device
	owner := make([]byte, len(d.seeds.Owner))
	shProof := make([]byte, len(d.proofs.Owner))
	ehProof := make([]byte, len(d.proofs.Endorsement))
	for _, value := range [][]byte{owner, shProof, ehProof} {
		if _, err := io.ReadFull(s.cfg.rand, value); err != nil {
			return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: clearing ownership: %v", err)
		}
	}
	d.seeds.Owner, d.proofs.Owner, d.proofs.Endorsement = owner, shProof, ehProof
	d.hier = hierarchyState{}
	s.startup.pcr.auth = nil
	// Only the lockout credential is cleared among the two possible callers.
	if c.handles[0] == tpm2.TPMRHLockout {
		c.sessions[0].responseAuthValue = nil
	}
	s.startup.hier.setEnabled(tpm2.TPMRHOwner, true)
	s.startup.hier.setEnabled(tpm2.TPMRHEndorsement, true)
	s.flushOwnership()

	d.da, d.daConfig = daState{}, daParameters{}
	// Part 1 resets the audit counter on Clear. The selected commands
	// and active log survive the ownership change.
	d.commandAudit.Counter = 0
	d.clockMS, d.resetCount, d.restartCnt = 0, 0, 0
	s.life.safe = true
	s.startup.pcr.changed()
	return nil, nil, nil
}

func (s *TPM) flushOwnership() {
	s.hierarchyFlushObjects(tpm2.TPMRHOwner)
	s.hierarchyFlushObjects(tpm2.TPMRHEndorsement)
	for h, o := range s.device.persistent {
		if o.Hierarchy == tpm2.TPMRHOwner || o.Hierarchy == tpm2.TPMRHEndorsement {
			s.obs.traceFlushedObject(o)
			delete(s.device.persistent, h)
		}
	}
	for n := range s.device.nv.all() {
		if n.platformCreated() {
			continue
		}
		s.obs.traceNVUndefined(n)
		s.device.nv.remove(n.Index)
	}
}
