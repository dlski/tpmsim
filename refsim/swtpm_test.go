package refsim

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Keep native reference dependencies and subprocesses inside refsim.
func stateEngines() []string {
	engines := []string{"platform", "Microsoft"}
	if os.Getenv("TPMSIM_SWTPM") == "1" {
		engines = append(engines, "swtpm")
	}
	return engines
}

func stateEngine(t *testing.T, engine string) transport.TPM {
	t.Helper()
	if engine == "swtpm" {
		return bootSWTPM(t, t.TempDir(), tpm2.TPMSUClear)
	}
	tr := platformOrReference(t, engine)
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Errorf("close %s: %v", engine, err)
		}
	})
	return tr
}

// Use a private socket and new process on every power-up. Only the state
// directory survives. The test owns both Startup and Shutdown commands.
func bootSWTPM(t *testing.T, dir string, mode tpm2.TPMSU) transport.TPM {
	t.Helper()
	// macOS Unix socket paths may be shorter than a Go test directory name.
	socketDir, err := os.MkdirTemp("/tmp", "sw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(socketDir) })
	path := filepath.Join(socketDir, "tpm")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "swtpm", "socket", "--tpm2", "--terminate",
		"--tpmstate", "dir="+dir, "--server", "type=unixio,path="+path,
		"--flags", "not-need-init,disable-auto-shutdown")
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var conn net.Conn
	for {
		conn, err = net.DialTimeout("unix", path, time.Second)
		if err == nil {
			break
		}
		select {
		case exit := <-done:
			t.Fatalf("swtpm before connect: %v (%s)", exit, log.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Cleanup(func() {
		conn.Close()
		if err := <-done; err != nil {
			t.Errorf("swtpm exit: %v (%s)", err, log.String())
		}
	})
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	tr := transport.FromReadWriteCloser(conn)
	if _, err := (tpm2.Startup{StartupType: mode}).Execute(tr); err != nil {
		t.Fatalf("swtpm Startup(%v): %v", mode, err)
	}
	return tr
}
