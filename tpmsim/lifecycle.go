package tpmsim

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/trace"
)

// Defaults for Options fields left at their zero value.
const (
	defaultMaxObjects   = 3
	defaultMaxSessions  = 3
	defaultManufacturer = "SIMU"
	defaultModel        = "tpmsim"
	defaultFirmware     = uint64(0x0001000000000000)
	defaultSpecRevision = 159
)

// Open manufactures or resumes an enrollment device. The caller must Close it.
func Open(opts ...Option) (*TPM, error) {
	return openWithProfile(DefaultProfile(), false, 0, opts...)
}

// openWithProfile applies options in order and takes a private copy of the
// seed and selected EK algorithms.
func openWithProfile(profile Profile, observe bool, traceCap int, opts ...Option) (*TPM, error) {
	resolved, err := profile.resolve()
	if err != nil {
		return nil, err
	}
	o := Options{}
	for i, f := range opts {
		if f == nil {
			return nil, fmt.Errorf("tpmsim: nil option at index %d", i)
		}
		f(&o)
	}
	seed := o.Seed
	if seed != nil {
		seed = append([]byte(nil), seed...)
	}
	obs := observationState{enabled: observe || traceCap > 0}
	if obs.enabled {
		// Independent of the seeded TPM stream and omitted from persistent state.
		obs.stream = rand.Text()
	}
	if traceCap > 0 {
		obs.ring = trace.New[traceRecord](traceCap)
		if o.TraceTiming {
			obs.traceOrigin = time.Now()
		}
	}
	s := &TPM{profile: resolved, obs: obs, cfg: openConfig{
		clock:       o.Clock,
		rand:        o.Rand,
		seed:        seed,
		statePath:   o.StatePath,
		maxObjects:  o.MaxObjects,
		maxSessions: o.MaxSessions,
	}}
	s.derived.commandList = commandAttributes(resolved)
	if s.cfg.clock == nil {
		s.cfg.clock = time.Now
	}
	if s.cfg.rand == nil {
		s.cfg.rand = rand.Reader
	}
	if s.cfg.maxObjects <= 0 {
		s.cfg.maxObjects = defaultMaxObjects
	}
	if s.cfg.maxSessions <= 0 {
		s.cfg.maxSessions = defaultMaxSessions
	}
	var img *image
	switch {
	case o.StatePath != "":
		if b, err := os.ReadFile(o.StatePath); err == nil {
			img, err = decodeImage(b)
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("tpmsim: reading state path: %w", err)
		} else if o.State != nil {
			img, err = decodeImage(o.State)
			if err != nil {
				return nil, err
			}
		}
	case o.State != nil:
		var err error
		img, err = decodeImage(o.State)
		if err != nil {
			return nil, err
		}
	}

	if img == nil {
		s.cfg.ekAlgs, err = resolved.manufactureEKs(o.EKAlgs)
		if err != nil {
			return nil, err
		}
		if err := validateIdentity(o.Vendor, s.cfg.ekAlgs); err != nil {
			return nil, err
		}
		if o.Vendor.SpecRevision == 0 {
			o.Vendor.SpecRevision = resolved.defaultRevision
		}
		s.cfg.vendor = normalizeVendor(o.Vendor)
		if err := s.manufacture(o.EKCA); err != nil {
			return nil, err
		}
	} else {
		if err := s.loadImage(img); err != nil {
			return nil, err
		}
	}
	s.life.lastRun = s.cfg.clock()
	s.startup.started = true
	return s, nil
}

func normalizeVendor(v Vendor) Vendor {
	if len(v.Manufacturer) != 4 {
		v.Manufacturer = defaultManufacturer
	}
	if v.Model == "" {
		v.Model = defaultModel
	}
	if v.FirmwareVersion == 0 {
		v.FirmwareVersion = defaultFirmware
	}
	if v.SpecRevision == 0 {
		v.SpecRevision = defaultSpecRevision
	}
	return v
}

// State returns a secret-bearing image at a command boundary. Without an
// orderly shutdown marker, reopening simulates an unorderly start. After
// Close, State returns a copy of the frozen image, excluding time spent
// closed.
func (s *TPM) State() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return append([]byte(nil), s.life.frozen...), nil
	}
	s.advanceClock()
	return s.encodeImage()
}

// Reset performs Shutdown(CLEAR) followed by Startup(CLEAR).
func (s *TPM) Reset() error { return s.hostStart(startReset) }

// Restart performs Shutdown(STATE) followed by Startup(CLEAR).
// On the platform profile, saved sessions and ordinary saved objects survive.
// Loaded resources and saved stClear objects expire. Use Reset to discard all contexts.
func (s *TPM) Restart() error { return s.hostStart(startRestart) }

func (s *TPM) hostStart(kind startKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return ErrClosed
	}
	seed, err := s.startSeed(kind)
	if err != nil {
		return err
	}

	// Charge the old epoch before starting the next one so Clock, saved
	// session deadlines and DA recovery account for this interval once.
	s.advanceClock()
	s.commitStart(kind, seed)
	if kind == startReset {
		s.traceLifecycle(lifecycleReset)
	} else {
		s.traceLifecycle(lifecycleRestart)
	}
	return nil
}

// Close saves a Shutdown(CLEAR) image and closes once. A failed save leaves the TPM open for retry.
func (s *TPM) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return nil
	}
	s.advanceClock()
	// Publish Close only after the state image is usable. If saving fails,
	// the caller retains a live TPM and can repair the path and retry.
	previous := s.life.shutdown
	s.life.shutdown = shutdownClear
	data, err := s.encodeImage()
	if err == nil && s.cfg.statePath != "" {
		err = s.writeStateFile(data)
	}
	if err != nil {
		s.life.shutdown = previous
		return err
	}
	s.life.frozen = data
	s.life.closed = true
	s.traceLifecycle(lifecycleClose)
	return nil
}
