package wire

import (
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// Error is a TPM response code travelling as a Go error.
type Error struct {
	Code tpm2.TPMRC
	msg  string
}

func (e *Error) Error() string { return e.msg }

// Errorf builds a response-code error.
func Errorf(code tpm2.TPMRC, format string, args ...any) error {
	return &Error{Code: code, msg: fmt.Sprintf(format, args...)}
}

// Format1 composes a FMT1 response code. kind is 0 for a handle error, 1 for a
// parameter error and 2 for a session error; n is the 1-based index.
func Format1(code tpm2.TPMRC, kind int, n int) tpm2.TPMRC {
	out := code | tpm2.TPMRC(n<<8)
	switch kind {
	case 1:
		out |= 0x40
	case 2:
		out |= 0x800
	}
	return out
}

func ParamError(code tpm2.TPMRC, n int) error {
	return &Error{Code: Format1(code, 1, n), msg: code.Error()}
}
func HandleError(code tpm2.TPMRC, n int) error {
	return &Error{Code: Format1(code, 0, n), msg: code.Error()}
}
func SessionError(code tpm2.TPMRC, n int) error {
	return &Error{Code: Format1(code, 2, n), msg: code.Error()}
}

// ReferenceError takes a one-based handle position. TPM_RC_REFERENCE_H<n-1>
// encodes the zero-based index in the warning itself.
func ReferenceError(n int) error {
	return &Error{Code: tpm2.TPMRC(0x910 + n - 1), msg: "tpmsim: handle references an entity that is not loaded"}
}

// ReferenceSessionError returns TPM_RC_REFERENCE_S<i>: the i-th (0-based)
// authorization session handle names a session that is not loaded.
func ReferenceSessionError(i int) error {
	return &Error{Code: tpm2.TPMRCReferenceS0 + tpm2.TPMRC(i), msg: "tpmsim: authorization session is not loaded"}
}
