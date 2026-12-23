module github.com/dlski/tpmsim/refsim

go 1.27

require (
	github.com/dlski/tpmsim/tpmsim v0.0.0
	github.com/google/go-tpm v0.9.8
	github.com/google/go-tpm-tools v0.4.11
)

require golang.org/x/sys v0.45.0 // indirect

replace github.com/dlski/tpmsim/tpmsim => ../tpmsim
