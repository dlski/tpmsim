package refsim

import (
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// sendCommand builds requests missing from the typed client. It preserves
// the full response code and body, including parameterSize and session data.
func sendCommand(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, sessions []tpm2.TPMSAuthCommand, params []byte) (uint32, []byte) {
	t.Helper()
	tag := tpm2.TPMSTNoSessions
	if len(sessions) != 0 {
		tag = tpm2.TPMSTSessions
	}
	var body []byte
	for _, h := range handles {
		body = binary.BigEndian.AppendUint32(body, uint32(h))
	}
	if len(sessions) != 0 {
		var area []byte
		for _, s := range sessions {
			area = append(area, tpm2.Marshal(s)...)
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(area)))
		body = append(body, area...)
	}
	body = append(body, params...)
	return sendFrame(t, tr, commandFrame(tag, cc, body))
}

func sendPasswordCommand(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handle tpm2.TPMHandle, params []byte) (uint32, []byte) {
	t.Helper()
	return sendCommand(t, tr, cc, []tpm2.TPMHandle{handle},
		[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}}, params)
}

func authResult(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, sessions []tpm2.TPMSAuthCommand, params []byte) tpm2.TPMRC {
	t.Helper()
	rc, _ := sendCommand(t, tr, cc, handles, sessions, params)
	return tpm2.TPMRC(rc)
}
