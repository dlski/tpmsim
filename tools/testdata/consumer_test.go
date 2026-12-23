// Copied into an independent Go module by tools/test-consumer.sh.
package consumer

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dlski/tpmsim/tpmaudit"
	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func TestConsumer(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPlatformCommands()
	device, err := tpmsim.NewBuilder().Profile(profile).Trace(4).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := (tpm2.ReadClock{}).Execute(device.Transport()); err != nil {
		t.Fatal(err)
	}
	_, history, err := device.Capture(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Records) != 1 || history.Records[0].Kind != inspect.RecordCommand || history.Records[0].CommandName != "TPM2_ReadClock" {
		t.Fatal("missing ReadClock trace")
	}

	viewer := tpmaudit.Handler(device)
	for _, path := range []string{"/audit", "/audit/dm-sans.woff2", "/supervisor"} {
		response := httptest.NewRecorder()
		viewer.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Body.Len() == 0 {
			t.Errorf("GET %s returned %d and %d bytes", path, response.Code, response.Body.Len())
		}
	}
}
