package policy_test

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/google/go-tpm/tpm2"
)

func ExampleCapability() {
	d, err := tpmsim.NewBuilder().WithPolicyExtensions().
		With(tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "TEST"})).Open()
	if err != nil {
		panic(err)
	}
	defer d.Close()
	tr := d.Transport()
	session, closeSession, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		panic(err)
	}
	defer closeSession()

	// Skip the four-byte property identifier to compare the manufacturer.
	err = policy.Capability(tr, session.Handle(), tpm2.TPMCapTPMProperties,
		uint32(tpm2.TPMPTManufacturer), 4, tpm2.TPMEOEq, []byte("TEST"))
	if err != nil {
		panic(err)
	}

	// PCR_Reset has a handle but no parameters. Only its command code is hashed.
	code := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCPCRReset))
	hash := sha256.Sum256(code)
	if err := policy.Parameters(tr, session.Handle(), hash[:]); err != nil {
		panic(err)
	}
	result, err := (tpm2.PolicyGetDigest{PolicySession: session.Handle()}).Execute(tr)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Policy digest: %d bytes\n", len(result.PolicyDigest.Buffer))
	// Output: Policy digest: 32 bytes
}
