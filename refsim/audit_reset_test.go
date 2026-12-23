package refsim

import (
	"bytes"
	"os"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestCommandAuditOrderlyReset(t *testing.T) {
	prepare := func(t *testing.T, tr transport.TPM) []byte {
		rc, _, _ := commandAuditSet(t, tr, tpm2.TPMRHOwner, tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCReadClock}, nil)
		if rc != 0 {
			t.Fatal(rc)
		}
		want := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
		if want.AuditCounter != 1 || len(want.AuditDigest.Buffer) == 0 {
			t.Fatal("missing initial audit record")
		}
		// Reset keeps configuration and counter but discards the live digest.
		want.AuditDigest.Buffer = nil
		return tpm2.Marshal(*want)
	}
	check := func(t *testing.T, tr transport.TPM, wantReport []byte) {
		after := commandAuditQuery(t, tr, tpm2.TPMRHNull, nil).ca
		if !bytes.Equal(wantReport, tpm2.Marshal(*after)) {
			t.Fatalf("reset report counter=%d len=%d", after.AuditCounter, len(after.AuditDigest.Buffer))
		}
	}
	t.Run("platform", func(t *testing.T) {
		tr := stateEngine(t, "platform")
		wantReport := prepare(t, tr)
		if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		check(t, tr, wantReport)
	})
	t.Run("Microsoft", func(t *testing.T) {
		s, err := simulator.Get()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		tr := transport.FromReadWriteCloser(s)
		wantReport := prepare(t, tr)
		if err := s.Reset(); err != nil {
			t.Fatal(err)
		}
		check(t, tr, wantReport)
	})
	if os.Getenv("TPMSIM_SWTPM") == "1" {
		t.Run("swtpm", func(t *testing.T) {
			dir := t.TempDir()
			var wantReport []byte
			if !t.Run("shutdown", func(t *testing.T) {
				tr := bootSWTPM(t, dir, tpm2.TPMSUClear)
				wantReport = prepare(t, tr)
				if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tr); err != nil {
					t.Fatal(err)
				}
			}) {
				return
			}
			check(t, bootSWTPM(t, dir, tpm2.TPMSUClear), wantReport)
		})
	}
}
