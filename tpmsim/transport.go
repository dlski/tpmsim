package tpmsim

// tpmTransport adapts a TPM to go-tpm's transport.TPMCloser.
type tpmTransport struct{ s *TPM }

// Send runs one whole command and returns its whole response.
func (t *tpmTransport) Send(cmd []byte) ([]byte, error) {
	return t.s.send(cmd)
}

// Close closes the TPM.
func (t *tpmTransport) Close() error { return t.s.Close() }

// rwConn is the io.ReadWriteCloser returned by TPM.RW.
type rwConn struct{ s *TPM }

// Write takes one whole command and buffers its response.
func (c *rwConn) Write(p []byte) (int, error) {
	if err := c.s.rwWrite(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read returns the buffered response.
func (c *rwConn) Read(p []byte) (int, error) { return c.s.rwRead(p) }

// Close closes the TPM.
func (c *rwConn) Close() error { return c.s.Close() }

// send executes one whole command and returns its whole response.
func (s *TPM) send(cmd []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return nil, ErrClosed
	}
	s.advanceClock()
	return s.dispatch(cmd), nil
}

// rwWrite buffers the response to one command.
func (s *TPM) rwWrite(cmd []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return ErrClosed
	}
	if s.rw.has {
		return ErrResponsePending
	}
	s.advanceClock()
	resp := s.dispatch(cmd)
	s.rw.pending = resp
	s.rw.off = 0
	s.rw.has = true
	return nil
}

// rwRead returns buffered response bytes.
func (s *TPM) rwRead(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.life.closed {
		return 0, ErrClosed
	}
	if !s.rw.has {
		return 0, ErrNoResponse
	}
	n := copy(p, s.rw.pending[s.rw.off:])
	s.rw.off += n
	if s.rw.off >= len(s.rw.pending) {
		s.rw.has = false
		s.rw.pending = nil
		s.rw.off = 0
	}
	return n, nil
}
