package tpmaudit_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/dlski/tpmsim/tpmaudit"
	"github.com/dlski/tpmsim/tpmsim"
)

func ExampleHandler() {
	device, err := tpmsim.NewBuilder().Trace(16).Open()
	if err != nil {
		log.Fatal(err)
	}
	defer device.Close()

	viewer := tpmaudit.Handler(device)
	request := httptest.NewRequest(http.MethodGet, "/supervisor", nil)
	response := httptest.NewRecorder()
	viewer.ServeHTTP(response, request)
	fmt.Println(response.Code)
	// Output: 200
}
