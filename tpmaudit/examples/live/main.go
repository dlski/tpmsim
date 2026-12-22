// Run with "go run ./examples/live" from tpmaudit. The program owns a
// disposable simulator. Only the local Go client can issue commands.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"example.org/tpmsim"
	"example.org/tpmsim/tpmaudit"
	"github.com/google/go-tpm/tpm2/transport"
)

func main() {
	open := flag.Bool("open", true, "open the audit view in the default browser")
	interval := flag.Duration("interval", 600*time.Millisecond, "pause between client commands")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *open, *interval); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, open bool, interval time.Duration) error {
	if interval <= 0 {
		return errors.New("interval must be positive")
	}
	device, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		Trace(32).With(tpmsim.WithTraceTiming()).Open()
	if err != nil {
		return err
	}
	defer device.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: tpmaudit.Handler(device), ReadHeaderTimeout: 5 * time.Second}
	defer server.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- server.Serve(listener)
		cancel()
	}()

	url := "http://" + listener.Addr().String() + "/audit?live=1"
	fmt.Println("tpmsim · Live audit view", url, "· PID", os.Getpid())
	fmt.Println("Measured boot → device enrollment → attestation. Press Ctrl-C to stop the viewer.")
	if open {
		if err := openBrowser(url); err != nil {
			log.Printf("Open the URL above manually (%v)", err)
		}
	}

	client := pacedClient{ctx, device.Transport(), interval}
	if err := runFlows(client); err != nil && ctx.Err() == nil {
		return err
	}
	if ctx.Err() == nil {
		// Closing freezes the public state and stops the viewer polling. Keep
		// serving this final capture until the user stops the HTTP server.
		if err := device.Close(); err != nil {
			return err
		}
		fmt.Println("Quote verified. Capture complete. Press Ctrl-C to stop the viewer.")
		<-ctx.Done()
	}
	select {
	case err := <-stopped:
		return err
	default:
		return nil
	}
}

// Wait on the client side so the trace shows the gap separately from the
// time spent inside TPM dispatch. The first wait lets the browser load.
type pacedClient struct {
	ctx      context.Context
	device   transport.TPM
	interval time.Duration
}

func (c pacedClient) Send(command []byte) ([]byte, error) {
	select {
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	case <-time.After(c.interval):
		return c.device.Send(command)
	}
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("Browser launcher exited (%v). Open %s manually.", err, url)
		}
	}()
	return nil
}
