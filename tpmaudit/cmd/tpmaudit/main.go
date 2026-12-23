package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dlski/tpmsim/tpmaudit"
	"github.com/dlski/tpmsim/tpmaudit/internal/enrollment"
	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	traceCapacity = 128
	ekCertIndex   = tpm2.TPMHandle(0x01C00002)
)

type demoSummary struct {
	NVLimit      int
	Trace        bool
	CertBytes    int
	CertChunks   int
	Recovered    bool
	EKHandle     uint32
	EKLife       uint64
	AKHandle     uint32
	AKLife       uint64
	ReusedHandle uint32
	ReusedLife   uint64
}

func main() {
	timing := flag.Bool("trace-timing", false, "measure elapsed host dispatch time in the trace (no added delay)")
	trace := flag.Bool("trace", true, "enable bounded command tracing")
	nv := flag.Int("nv", 1024, "NV buffer transfer limit in bytes")
	port := flag.Int("port", 0, "loopback TCP port (0 chooses a free port)")
	demo := flag.String("demo", "enroll", "scenario to run before inspection (enroll or platform)")
	flag.Parse()

	var opts []tpmsim.Option
	if *timing {
		opts = append(opts, tpmsim.WithTraceTiming())
	}
	if err := run(*trace, *nv, *port, *demo, opts...); err != nil {
		fmt.Fprintln(os.Stderr, "tpmaudit demo:", err)
		os.Exit(1)
	}
}

func run(traceOn bool, nvLimit, port int, demo string, opts ...tpmsim.Option) error {
	if port < 0 || port > 65535 {
		return fmt.Errorf("port %d is outside 0..65535", port)
	}
	device, err := openDevice(nvLimit, traceOn, demo, opts...)
	if err != nil {
		return err
	}
	defer device.Close()

	path := "/"
	if demo == "platform" {
		if err := platformDemo(device); err != nil {
			return err
		}
		path = "/supervisor"
	} else {
		summary, err := enroll(device)
		if err != nil {
			return err
		}
		fmt.Printf("enrollment: nv-limit=%d trace=%t cert-bytes=%d cert-chunks=%d credential=recovered ek-life=%d ak-life=%d reused-handle=%#x reused-life=%d\n",
			summary.NVLimit, summary.Trace, summary.CertBytes, summary.CertChunks, summary.EKLife, summary.AKLife, summary.ReusedHandle, summary.ReusedLife)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("listen on loopback: %w", err)
	}
	defer ln.Close()
	fmt.Printf("tpmsim · Audit view: http://%s/audit\n", ln.Addr().String())
	fmt.Printf("Classic viewer (no JavaScript): http://%s%s\n", ln.Addr().String(), path)

	srv := &http.Server{
		Handler:           tpmaudit.Handler(device),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func openDevice(nvLimit int, traceOn bool, demo string, opts ...tpmsim.Option) (*tpmsim.TPM, error) {
	profile := tpmsim.DefaultProfile().WithNVBufferMax(nvLimit)
	switch demo {
	case "enroll":
	case "platform":
		profile = profile.WithPlatformCommands()
	default:
		return nil, fmt.Errorf("unknown demo %q, choose enroll or platform", demo)
	}
	b := tpmsim.NewBuilder().Profile(profile).Inspect().With(opts...)
	if traceOn {
		b = b.Trace(traceCapacity)
	}
	return b.Open()
}

func enroll(device *tpmsim.TPM) (demoSummary, error) {
	var sum demoSummary
	tr := device.Transport()

	limit, err := advertisedNVMax(tr)
	if err != nil {
		return sum, err
	}
	ek, err := enrollment.CreatePrimary(tr, tpm2.RSAEKTemplate)
	if err != nil {
		return sum, fmt.Errorf("create EK: %w", err)
	}
	cert, chunks, err := readEKCert(tr, ekCertIndex, limit)
	if err != nil {
		return sum, err
	}
	if want := device.EKCertificate(tpmsim.EKRSA2048); !bytes.Equal(cert, want) {
		return sum, errors.New("EK certificate differs from the manufactured certificate")
	}
	ak, err := enrollment.CreatePrimary(tr, enrollment.AKTemplate())
	if err != nil {
		return sum, fmt.Errorf("create AK: %w", err)
	}
	if err := enrollment.Activate(tr, ek, ak, syntheticSecret()); err != nil {
		return sum, err
	}

	sum.CertBytes = len(cert)
	sum.CertChunks = chunks
	sum.Recovered = true
	sum.EKHandle = uint32(ek.ObjectHandle)
	sum.AKHandle = uint32(ak.ObjectHandle)

	snap, err := device.Snapshot()
	if err != nil {
		return sum, fmt.Errorf("snapshot before flush: %w", err)
	}
	eko, ok := findObject(snap, sum.EKHandle)
	if !ok {
		return sum, errors.New("EK is missing from the snapshot")
	}
	ako, ok := findObject(snap, sum.AKHandle)
	if !ok {
		return sum, errors.New("AK is missing from the snapshot")
	}
	sum.EKLife = eko.Lifetime
	sum.AKLife = ako.Lifetime

	if _, err := (tpm2.FlushContext{FlushHandle: ak.ObjectHandle}).Execute(tr); err != nil {
		return sum, fmt.Errorf("flush AK: %w", err)
	}
	next, err := enrollment.CreatePrimary(tr, enrollment.AKTemplate())
	if err != nil {
		return sum, fmt.Errorf("create replacement AK: %w", err)
	}
	sum.ReusedHandle = uint32(next.ObjectHandle)
	if sum.ReusedHandle != sum.AKHandle {
		return sum, fmt.Errorf("replacement AK got handle %#x, want reused %#x", sum.ReusedHandle, sum.AKHandle)
	}

	final, err := device.Snapshot()
	if err != nil {
		return sum, fmt.Errorf("snapshot after reuse: %w", err)
	}
	no, ok := findObject(final, sum.ReusedHandle)
	if !ok {
		return sum, errors.New("replacement AK is missing from the snapshot")
	}
	sum.ReusedLife = no.Lifetime
	if sum.ReusedLife == sum.AKLife {
		return sum, errors.New("reused handle kept the old object lifetime")
	}
	sum.NVLimit = final.Instance.Profile.NVBufferMax
	sum.Trace = final.Observation.Trace.Enabled
	return sum, nil
}

func advertisedNVMax(tr transport.TPM) (int, error) {
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTNVBufferMax),
		PropertyCount: 1,
	}).Execute(tr)
	if err != nil {
		return 0, fmt.Errorf("NV buffer capability: %w", err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		return 0, fmt.Errorf("NV buffer capability: %w", err)
	}
	for _, p := range props.TPMProperty {
		if p.Property == tpm2.TPMPTNVBufferMax && p.Value > 0 {
			return int(p.Value), nil
		}
	}
	return 0, errors.New("TPM_PT_NV_BUFFER_MAX is unavailable")
}

func readEKCert(tr transport.TPM, index tpm2.TPMHandle, limit int) ([]byte, int, error) {
	nrsp, err := (tpm2.NVReadPublic{NVIndex: index}).Execute(tr)
	if err != nil {
		return nil, 0, fmt.Errorf("read EK certificate public area: %w", err)
	}
	npub, err := nrsp.NVPublic.Contents()
	if err != nil {
		return nil, 0, fmt.Errorf("parse EK certificate public area: %w", err)
	}
	size := int(npub.DataSize)
	if size == 0 {
		return nil, 0, errors.New("EK certificate NV index is empty")
	}
	named := tpm2.NamedHandle{Handle: index, Name: nrsp.NVName}
	out := make([]byte, 0, size)
	chunks := 0
	for off := 0; off < size; {
		chunk := min(size-off, limit)
		r, err := (tpm2.NVRead{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    named,
			Size:       uint16(chunk),
			Offset:     uint16(off),
		}).Execute(tr)
		if err != nil {
			return nil, chunks, fmt.Errorf("read EK certificate at offset %d: %w", off, err)
		}
		if len(r.Data.Buffer) == 0 {
			return nil, chunks, errors.New("empty EK certificate read chunk")
		}
		out = append(out, r.Data.Buffer...)
		off += len(r.Data.Buffer)
		chunks++
	}
	if len(out) != size {
		return nil, chunks, fmt.Errorf("EK certificate read %d bytes, want %d", len(out), size)
	}
	return out, chunks, nil
}

func syntheticSecret() []byte {
	sum := sha256.Sum256([]byte("tpmaudit synthetic enrollment credential"))
	return sum[:]
}

func findObject(snap inspect.Snapshot, handle uint32) (inspect.Object, bool) {
	for _, o := range snap.Startup.Objects {
		if o.Handle == handle {
			return o, true
		}
	}
	return inspect.Object{}, false
}
