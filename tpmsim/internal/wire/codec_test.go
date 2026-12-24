package wire

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestTPM2BReadBoundary(t *testing.T) {
	var w Writer
	w.TPM2B([]byte{0xab, 0xcd})
	w.U32(0x10203040)
	if !bytes.Equal(w.Bytes(), []byte{0, 2, 0xab, 0xcd, 0x10, 0x20, 0x30, 0x40}) {
		t.Fatalf("wrong encoding %x", w.Bytes())
	}
	r := NewReader(w.Bytes())
	if !bytes.Equal(r.TPM2B(), []byte{0xab, 0xcd}) || r.U32() != 0x10203040 || r.Remaining() != 0 || r.Err() != nil {
		t.Fatal("bad field boundary")
	}
	for i := 0; i < 4; i++ {
		r := NewReader(w.Bytes()[:i])
		r.TPM2B()
		var failure *Error
		first := r.Err()
		if !errors.As(first, &failure) || failure.Code != tpm2.TPMRCCommandSize {
			t.Fatalf("length %d: %v", i, first)
		}
		r.U32()
		if first != r.Err() {
			t.Fatal("subsequent read replaced first failure")
		}
	}
}

func TestBlamePositions(t *testing.T) {
	for _, c := range []struct {
		err  error
		want tpm2.TPMRC
	}{
		{HandleError(tpm2.TPMRCValue, 2), 0x284},
		{ParamError(tpm2.TPMRCValue, 2), 0x2c4},
		{SessionError(tpm2.TPMRCValue, 2), 0xa84},
		{ReferenceError(2), 0x911},
		{ReferenceSessionError(1), 0x919},
	} {
		var rc *Error
		if !errors.As(c.err, &rc) || rc.Code != c.want {
			t.Fatalf("want %#x, got %+v", c.want, rc)
		}
	}
}

// AuthValue owns its bytes after decoding. A declared length alone must
// not turn a truncated field into a well-framed oversize parameter.
func TestReadAuthValue(t *testing.T) {
	raw := []byte{0, 6, 0, 1, 0, 2, 0, 0}
	auth, err := ReadAuthValue(NewReader(raw), 1)
	clear(raw)
	if err != nil || !bytes.Equal(auth, []byte{0, 1, 0, 2}) {
		t.Fatalf("decoded authValue %x: %v", auth, err)
	}
	for _, tc := range []struct {
		raw  []byte
		want tpm2.TPMRC
	}{
		{[]byte{0, 65, 1}, tpm2.TPMRCCommandSize},
		{append([]byte{0, 65}, make([]byte, 65)...), 0x1d5},
	} {
		_, err := ReadAuthValue(NewReader(tc.raw), 1)
		var e *Error
		if !errors.As(err, &e) || e.Code != tc.want {
			t.Fatalf("field length %d: %v, want %#x", len(tc.raw), err, tc.want)
		}
	}
}

func TestBoundedTPM2B(t *testing.T) {
	input := []byte{0, 2, 1, 2, 3}
	r := NewReader(input)
	got, err := r.BoundedTPM2B(2, 3)
	input[2] = 9
	if err != nil || !bytes.Equal(got, []byte{1, 2}) || r.U8() != 3 {
		t.Fatalf("want independent payload and next field intact, got %x, %v", got, err)
	}

	for _, tc := range []struct {
		input []byte
		want  tpm2.TPMRC
	}{
		{[]byte{0}, tpm2.TPMRCCommandSize},
		{[]byte{0, 2, 1}, tpm2.TPMRCCommandSize},
		{[]byte{0, 3}, 0x3d5}, // SIZE on parameter 3 takes precedence over missing data.
	} {
		_, err := NewReader(tc.input).BoundedTPM2B(2, 3)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != tc.want {
			t.Errorf("%x: got %v, want %#x", tc.input, err, tc.want)
		}
	}
}
