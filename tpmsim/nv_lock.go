package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// startupClear applies the Startup(CLEAR) rules to this area: temporary
// read/write locks are released, a write lock made permanent by WRITE_DEFINE
// survives, and CLEAR_STCLEAR loses its contents and written state.
func (n *nvArea) startupClear() {
	a := &n.Public.Attributes
	if a.ReadSTClear {
		a.ReadLocked = false
	}
	if a.WriteSTClear && !a.WriteDefine {
		a.WriteLocked = false
	}
	if a.ClearSTClear {
		n.clear()
	}
}

// clear discards the bytes and both written flags without recording a write.
func (n *nvArea) clear() {
	n.Written = false
	n.Public.Attributes.Written = false
	clear(n.Data)
}

func (n *nvArea) readLocked() bool  { return n.Public.Attributes.ReadLocked }
func (n *nvArea) writeLocked() bool { return n.Public.Attributes.WriteLocked }

// lockRead sets READLOCKED and reports whether this call changed it.
func (n *nvArea) lockRead() bool {
	if n.Public.Attributes.ReadLocked {
		return false
	}
	n.Public.Attributes.ReadLocked = true
	return true
}

// lockWrite sets WRITELOCKED and reports whether this call changed it.
func (n *nvArea) lockWrite() bool {
	if n.Public.Attributes.WriteLocked {
		return false
	}
	n.Public.Attributes.WriteLocked = true
	return true
}

// cmdNVReadLock implements TPM2_NV_ReadLock (Part 3 §31.14).
// Check read access and READ_STCLEAR before locking even an unwritten index.
func cmdNVReadLock(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	n := s.device.nv.lookup(c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	if err := c.nvPermission(0, n, nvRead); err != nil {
		return nil, nil, err
	}
	if !n.Public.Attributes.ReadSTClear {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	if n.lockRead() {
		s.obs.traceNVLock(traceEffectNVReadLocked, n)
	}
	return nil, nil, nil
}

// cmdNVWriteLock implements TPM2_NV_WriteLock (Part 3 §31.11).
// Require write access and WRITE_STCLEAR or WRITE_DEFINE before locking.
func cmdNVWriteLock(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	n := s.device.nv.lookup(c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	if err := c.nvPermission(0, n, nvWrite); err != nil {
		return nil, nil, err
	}
	a := n.Public.Attributes
	if !a.WriteSTClear && !a.WriteDefine {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	if n.lockWrite() {
		s.obs.traceNVLock(traceEffectNVWriteLocked, n)
	}
	return nil, nil, nil
}
