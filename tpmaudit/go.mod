module example.org/tpmsim/tpmaudit

go 1.27

require (
	example.org/tpmsim v0.0.0
	github.com/google/go-tpm v0.9.8
)

require golang.org/x/sys v0.8.0 // indirect

replace example.org/tpmsim => ../tpmsim
