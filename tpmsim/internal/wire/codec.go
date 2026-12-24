// Package wire encodes TPM values and tracks parsing failures in command order.
package wire

import (
	"encoding/binary"

	"github.com/google/go-tpm/tpm2"
)

// Reader records TPM_RC_COMMAND_SIZE on a read past the end. Check Err before
// using the decoded values.
type Reader struct {
	b   []byte
	off int
	err error
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }

func (r *Reader) Remaining() int { return len(r.b) - r.off }

func (r *Reader) Fail() {
	if r.err == nil {
		r.err = &Error{Code: tpm2.TPMRCCommandSize, msg: "tpmsim: command parameters truncated"}
	}
}

// Take advances by n bytes and returns a view into the input. On failure it
// records a size error and leaves the offset unchanged.
func (r *Reader) Take(n int) []byte {
	if n < 0 || r.Remaining() < n {
		r.Fail()
		return nil
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func (r *Reader) U8() uint8 {
	v := r.Take(1)
	if v == nil {
		return 0
	}
	return v[0]
}

func (r *Reader) U16() uint16 {
	v := r.Take(2)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *Reader) U32() uint32 {
	v := r.Take(4)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *Reader) Handle() tpm2.TPMHandle { return tpm2.TPMHandle(r.U32()) }

// TPM2B returns a view of the payload in the input buffer.
func (r *Reader) TPM2B() []byte {
	n := int(r.U16())
	return r.Take(n)
}

// BoundedTPM2B copies the payload. An oversized declared length gives
// SIZE at the one-based parameter position, even if the body is missing.
// A truncated field within the limit gives COMMAND_SIZE.
func (r *Reader) BoundedTPM2B(limit, param int) ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	n := int(r.U16())
	if r.err != nil {
		return nil, r.err
	}
	if n > limit {
		return nil, ParamError(tpm2.TPMRCSize, param)
	}
	b := r.Take(n)
	if r.err != nil {
		return nil, r.err
	}
	return append([]byte(nil), b...), nil
}

// Rest returns a view of the unread input bytes.
func (r *Reader) Rest() []byte { return r.b[r.off:] }

// Public reads a TPM2B_PUBLIC. Decode and length mismatches identify parameter
// 2. Detecting trailing bytes relies on go-tpm preserving the size of a valid
// TPMT_PUBLIC when re-encoding it.
func (r *Reader) Public() (*tpm2.TPMTPublic, error) {
	n := int(r.U16())
	if r.err != nil {
		return nil, r.err
	}
	b := r.Take(n)
	if r.err != nil {
		return nil, r.err
	}
	return DecodePublic(b)
}

// DecodePublic checks a complete TPMT_PUBLIC supplied as parameter 2.
func DecodePublic(b []byte) (*tpm2.TPMTPublic, error) {
	p, err := tpm2.Unmarshal[tpm2.TPMTPublic](b)
	if err != nil {
		return nil, ParamError(tpm2.TPMRCValue, 2)
	}
	if len(tpm2.Marshal(*p)) != len(b) {
		return nil, ParamError(tpm2.TPMRCValue, 2)
	}
	return p, nil
}

// Writer appends TPM wire values to a byte slice.
type Writer struct{ b []byte }

func (w *Writer) U8(v uint8)   { w.b = append(w.b, v) }
func (w *Writer) U16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *Writer) U32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *Writer) U64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *Writer) Raw(b []byte) { w.b = append(w.b, b...) }

// TPM2B writes a two-byte size and payload. The length must fit in a uint16.
func (w *Writer) TPM2B(b []byte) {
	w.U16(uint16(len(b)))
	w.Raw(b)
}

// Public writes a TPM2B_PUBLIC.
func (w *Writer) Public(p *tpm2.TPMTPublic) { w.TPM2B(tpm2.Marshal(*p)) }

// Bytes aliases the writer's buffer. Copy it before modifying it independently.
func (w *Writer) Bytes() []byte { return w.b }

// Err returns the first read failure, or nil if all fields were available.
func (r *Reader) Err() error { return r.err }
