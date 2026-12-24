package tpmsim

import (
	"fmt"
	"os"
	"path/filepath"
)

func (s *TPM) writeStateFile(data []byte) error {
	dir := filepath.Dir(s.cfg.statePath)
	tmp, err := os.CreateTemp(dir, ".tpmsim-*.tmp")
	if err != nil {
		return fmt.Errorf("tpmsim: creating state file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("tpmsim: writing state file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("tpmsim: chmod state file: %w", err)
	}
	// Reach storage before the rename, or a power loss could replace a good
	// image with an incomplete one.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("tpmsim: syncing state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("tpmsim: closing state file: %w", err)
	}
	if err := os.Rename(tmpName, s.cfg.statePath); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("tpmsim: renaming state file: %w", err)
	}
	return nil
}
