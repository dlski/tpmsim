package tpmaudit

import "fmt"

// attributeBit ties the displayed bit name to its interpretation. The compact
// server-rendered pages and the interactive inspector use the same positions.
type attributeBit struct {
	Bit        uint
	Name, Help string
}

type attributeNote struct{ Title, Text string }

type auditAttributes struct {
	Type, Mask string
	Flags      []attributeBit
	Off        []attributeBit `json:",omitempty"`
	Notes      []attributeNote
}

// TCG TPM Library v185, Part 2 §8.3, table 37.
// Keep bit order stable across keys. A clear flag can matter as much as a
// set flag, especially for authorization and duplication.
type bitDefinition struct {
	Bit           uint
	Name, On, Off string
}

var objectBits = []bitDefinition{
	{1, "fixedTPM", "Cannot change hierarchies", "Hierarchy may change"},
	{2, "stClear", "Clear startup discards saved contexts", "Saved contexts may survive startup"},
	{4, "fixedParent", "Cannot move to another parent", "Parent may change"},
	{5, "sensitiveDataOrigin", "TPM created the secret material", "Caller supplied some secret material"},
	{6, "userWithAuth", "Accepts a password or HMAC", "Use requires a policy session"},
	{7, "adminWithPolicy", "Admin actions require a policy", "Admin can also use the auth value"},
	{8, "firmwareLimited", "Bound to a firmware version", "No firmware binding required"},
	{9, "svnLimited", "Bound to a security version", "No security version binding required"},
	{10, "noDA", "Failed guesses bypass lockout", "Failed guesses count toward lockout"},
	{11, "encryptedDuplication", "Duplication needs an inner wrapper", "No extra encryption required"},
	{16, "restricted", "TPM checks the data format", "No extra format restriction"},
	{17, "decrypt", "Can decrypt compatible data", "Cannot decrypt"},
	{18, "sign", "Signing allowed", "Cannot sign"},
	{19, "x509sign", "Blocks general signing commands", "No extra block on TPM2_Sign"},
}

// TCG TPM Library v185, Part 2 §13.4, table 249. Bits 4–7 encode
// TPM_NT and appear separately in the public details.
var nvBits = []bitDefinition{
	{0, "PPWRITE", "Platform can authorize updates", "No platform write access"},
	{1, "OWNERWRITE", "Owner can authorize updates", "No owner write access"},
	{2, "AUTHWRITE", "Index secret can authorize updates", "Index secret cannot allow updates"},
	{3, "POLICYWRITE", "Index policy can authorize updates", "No policy-based write access"},
	{10, "POLICY_DELETE", "Removal requires a policy check", "Standard removal rules apply"},
	{11, "WRITELOCKED", "Updates are currently blocked", "No write lock is active"},
	{12, "WRITEALL", "NV_Write must replace all bytes", "No full-write requirement"},
	{13, "WRITEDEFINE", "Can lock writes for this definition", "No lock for the life of this index"},
	{14, "WRITE_STCLEAR", "Can lock writes until reset or restart", "No temporary write lock option"},
	{15, "GLOBALLOCK", "Global write lock covers this index", "Global write lock skips this index"},
	{16, "PPREAD", "Platform can authorize reads", "No platform read access"},
	{17, "OWNERREAD", "Owner can authorize reads", "No owner read access"},
	{18, "AUTHREAD", "Index secret can authorize reads", "Index secret cannot allow reads"},
	{19, "POLICYREAD", "Index policy can authorize reads", "No policy-based read access"},
	{25, "NO_DA", "Failed guesses bypass lockout", "Guess protection applies"},
	{26, "ORDERLY", "Saving can wait until shutdown", "Updates persist immediately"},
	{27, "CLEAR_STCLEAR", "Reset or restart clears written status", "Restart preserves written status"},
	{28, "READLOCKED", "Reads are blocked until reset or restart", "No read lock is active"},
	{29, "WRITTEN", "This index has been initialized", "No data available to read yet"},
	{30, "PLATFORMCREATE", "Platform controls removal", "Owner controls removal"},
	{31, "READ_STCLEAR", "Can lock reads until reset or restart", "No temporary read lock option"},
}

func (a *auditAttributes) add(mask uint32, f bitDefinition) {
	if mask&(1<<f.Bit) != 0 {
		a.Flags = append(a.Flags, attributeBit{f.Bit, f.Name, f.On})
	} else {
		a.Off = append(a.Off, attributeBit{f.Bit, f.Name, f.Off})
	}
}

func flagNames(flags []attributeBit) []string {
	var names []string
	for _, f := range flags {
		names = append(names, f.Name)
	}
	return names
}

func nvAttrNames(mask uint32) []string { return flagNames(nvAttributes(mask).Flags) }

// These are interpretations of set bits, never a guess at a key's identity.
func objectAttributes(mask uint32, typ uint16) *auditAttributes {
	a := &auditAttributes{Type: "TPMA_OBJECT", Mask: fmt.Sprintf("0x%08X", mask), Flags: []attributeBit{}}
	for _, f := range objectBits {
		// Read each flag in light of this key's type and related settings.
		switch {
		case f.Bit == 18 && typ == 0x0025:
			f = bitDefinition{18, "encrypt", "Can encrypt data", "Cannot encrypt"}
		case f.Bit == 19 && (mask&(1<<18) == 0 || typ == 0x0025):
			f.Off = "Only applies to signing keys"
		case f.Bit == 11 && mask&(1<<4) != 0:
			f.Off = "Fixed parent blocks duplication"
		case typ == 0x0001 || typ == 0x0023:
			switch f.Bit {
			case 5:
				f.On = "TPM generated the private key"
			case 16:
				if mask&0x60000 == 0x40000 {
					f.On = "Only signs data the TPM hashed"
				}
				if mask&0x60000 == 0x20000 {
					f.On = "Cannot decrypt ordinary messages"
				}
			case 17:
				if mask&0x10000 != 0 {
					f.On = "Can unwrap keys or credentials"
				}
			case 18:
				if mask&0x10000 != 0 {
					f.On = "Can sign TPM attestations"
				}
			}
		}
		a.add(mask, f)
	}
	if typ == 0x0001 || typ == 0x0023 { // RSA or ECC
		switch mask & 0x70000 {
		case 0x50000:
			if mask&(1<<19) != 0 {
				a.Notes = append(a.Notes, attributeNote{"restricted + sign + x509sign", "This key can sign attestations, but general signing commands are blocked."})
				break
			}
			a.Notes = append(a.Notes, attributeNote{"restricted + sign", "This key can sign TPM attestations. To sign an external message, the TPM must hash it and issue a validation ticket."})
		case 0x30000:
			a.Notes = append(a.Notes, attributeNote{"restricted + decrypt", "This key protects other keys or credentials. It cannot decrypt ordinary messages."})
		}
	}
	if mask&0x12 == 0x12 {
		a.Notes = append(a.Notes, attributeNote{"fixedTPM + fixedParent", "This key stays under the same parent in the same hierarchy. Its handle can still change."})
	}
	if mask&0xc0 == 0xc0 {
		a.Notes = append(a.Notes, attributeNote{"userWithAuth + adminWithPolicy", "A password can authorize use. Admin actions still require a policy session."})
	}
	return a
}

func nvAttributes(mask uint32) *auditAttributes {
	a := &auditAttributes{Type: "TPMA_NV", Mask: fmt.Sprintf("0x%08X", mask), Flags: []attributeBit{}}
	// An authorization route may be set even when a lock blocks its use.
	for _, f := range nvBits {
		switch {
		case f.Bit <= 3 && mask&(1<<11) != 0:
			f.On = "Authorized path, but writes are locked"
		case f.Bit >= 16 && f.Bit <= 19:
			if mask&(1<<28) != 0 {
				f.On = "Authorized path, but reads are locked"
			} else if mask&(1<<29) == 0 {
				f.On = "Authorized path, waiting for data"
			}
		case f.Bit == 12 && mask&0xf0 != 0:
			f.Off = "Only applies to ordinary data"
		}
		a.add(mask, f)
	}
	if mask&0x800 != 0 && mask&0xf != 0 {
		a.Notes = append(a.Notes, attributeNote{"WRITELOCKED", "The lock blocks writes even when a write authorization is available."})
	}
	if mask&0x10000000 != 0 && mask&0xf0000 != 0 {
		a.Notes = append(a.Notes, attributeNote{"READLOCKED", "The lock blocks reads even when a read authorization is available."})
	}
	return a
}
