package tpmaudit

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func formatHandle(h uint32) string { return fmt.Sprintf("0x%08X", h) }

func formatHandleOr(h uint32, empty string) string {
	if h == 0 {
		return empty
	}
	return formatHandle(h)
}

func formatIndex(h uint32) string { return fmt.Sprintf("0x%08X", h) }

func formatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", b)
}

func formatHexOr(b []byte, empty string) string {
	if len(b) == 0 {
		return empty
	}
	return fmt.Sprintf("%x", b)
}

func formatFirmware(v uint64) string {
	return fmt.Sprintf("0x%08X_%08X", uint32(v>>32), uint32(v))
}

func formatRevision(rev uint32) string {
	if rev >= 100 {
		return fmt.Sprintf("%d.%02d (%d)", rev/100, rev%100, rev)
	}
	return strconv.FormatUint(uint64(rev), 10)
}

func formatClock(ms uint64) string {
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	return fmt.Sprintf("%d.%03d s (%d ms)", ms/1000, ms%1000, ms)
}

func formatMS(ms uint64) string { return fmt.Sprintf("%d ms", ms) }

func yesNo(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func shutdownLabel(s uint8) string {
	switch s {
	case 0:
		return "None"
	case 1:
		return "Clear"
	case 2:
		return "State"
	default:
		return "Unknown"
	}
}

func ekAlgLabel(alg inspect.EKAlg) string {
	switch alg {
	case inspect.EKRSA2048:
		return "RSA-2048 (L-1)"
	case inspect.EKECCP256:
		return "ECC P-256 (L-2)"

	case inspect.EKMLKEM768:
		return "ML-KEM-768 (H-27)"
	default:
		return "EK " + strconv.Itoa(int(alg))
	}
}

func hierarchyLabel(h uint32) string {
	switch h {
	case 0:
		return "—"
	case 0x40000001:
		return "Owner (0x40000001)"
	case 0x40000007:
		return "Null (0x40000007)"
	case 0x4000000A:
		return "Lockout (0x4000000A)"
	case 0x4000000B:
		return "Endorsement (0x4000000B)"
	case 0x4000000C:
		return "Platform (0x4000000C)"
	case 0x4000000D:
		return "Platform NV (0x4000000D)"
	default:
		return formatHandle(h)
	}
}

func nvIndexLabel(n inspect.NV) string {
	if !n.ProvisionedEK {
		return "NV index"
	}
	switch n.Index {
	case 0x01C00002:
		return "EK certificate · RSA-2048 (L-1)"
	case 0x01C0000A:
		return "EK certificate · ECC P-256 (L-2)"

	case 0x01C00062:
		return "EK certificate · ML-KEM-768 (H-27)"
	default:
		return "NV index"
	}
}

func sessionTypeLabel(t uint16) string {
	switch t {
	case inspect.SessionHMAC:
		return "HMAC"
	case inspect.SessionPolicy:
		return "Policy"
	case inspect.SessionTrial:
		return "Trial"
	default:
		return fmt.Sprintf("Type 0x%04X", t)
	}
}

var algNames = map[uint16]string{
	0x0001: "RSA",
	0x0004: "SHA-1",
	0x0005: "HMAC",
	0x0006: "AES",
	0x0007: "MGF1",
	0x0008: "Keyed hash",
	0x000A: "XOR",
	0x000B: "SHA-256",
	0x000C: "SHA-384",
	0x000D: "SHA-512",
	0x0010: "NULL",
	0x0012: "SM3-256",
	0x0013: "SM4",
	0x0014: "RSASSA",
	0x0015: "RSAES",
	0x0016: "RSAPSS",
	0x0017: "OAEP",
	0x0018: "ECDSA",
	0x0019: "ECDH",
	0x001A: "ECDAA",
	0x001B: "SM2",
	0x001C: "ECSCHNORR",
	0x001D: "ECMQV",
	0x0020: "KDF1_SP800_56A",
	0x0021: "KDF2",
	0x0022: "KDF1_SP800_108",
	0x0023: "ECC",
	0x0025: "Symmetric cipher",
	0x0026: "Camellia",
	0x003F: "CMAC",
	0x0040: "CTR",
	0x0041: "OFB",
	0x0042: "CBC",
	0x0043: "CFB",
	0x0044: "ECB",

	0x00A0: "ML-KEM",
	0x00A1: "ML-DSA",
}

func algLabel(a uint16) string {
	if a == 0 {
		return "Not reported"
	}
	if n, ok := algNames[a]; ok {
		return n
	}
	return fmt.Sprintf("Algorithm 0x%04X", a)
}

func objectTypeLabel(t uint16) string {
	switch t {
	case 0:
		return "Not reported"
	case 0x0001:
		return "RSA"
	case 0x0008:
		return "Keyed hash"
	case 0x0023:
		return "ECC"
	case 0x0025:
		return "Symmetric cipher"

	case 0x00A0:
		return "ML-KEM-768"
	case 0x00A1:
		return "ML-DSA-65"
	default:
		return fmt.Sprintf("Type 0x%04X", t)
	}
}

func schemeLabel(p inspect.Public) string {
	scheme, hash := p.Scheme, p.SchemeHash
	if scheme == 0 || scheme == 0x0010 {
		return ""
	}
	out := algLabel(scheme)
	if hash != 0 && hash != 0x0010 {
		out += " / " + algLabel(hash)
	}
	return out
}

func algAttrNames(attrs uint32) []string {
	var out []string
	add := func(bit uint32, name string) {
		if attrs&bit != 0 {
			out = append(out, name)
		}
	}
	add(0x0001, "asymmetric")
	add(0x0002, "symmetric")
	add(0x0004, "hash")
	add(0x0008, "object")
	add(0x0100, "signing")
	add(0x0200, "encrypting")
	add(0x0400, "method")
	return out
}

var rcNames = map[uint32]string{
	0x000: "TPM_RC_SUCCESS",
	0x01E: "TPM_RC_BAD_TAG",
	0x081: "TPM_RC_ASYMMETRIC",
	0x082: "TPM_RC_ATTRIBUTES",
	0x083: "TPM_RC_HASH",
	0x084: "TPM_RC_VALUE",
	0x085: "TPM_RC_HIERARCHY",
	0x087: "TPM_RC_KEY_SIZE",
	0x088: "TPM_RC_MGF",
	0x089: "TPM_RC_MODE",
	0x08A: "TPM_RC_TYPE",
	0x08B: "TPM_RC_HANDLE",
	0x08C: "TPM_RC_KDF",
	0x08D: "TPM_RC_RANGE",
	0x08E: "TPM_RC_AUTH_FAIL",
	0x08F: "TPM_RC_NONCE",
	0x090: "TPM_RC_PP",
	0x092: "TPM_RC_SCHEME",
	0x095: "TPM_RC_SIZE",
	0x096: "TPM_RC_SYMMETRIC",
	0x097: "TPM_RC_TAG",
	0x098: "TPM_RC_SELECTOR",
	0x09A: "TPM_RC_INSUFFICIENT",
	0x09B: "TPM_RC_SIGNATURE",
	0x09C: "TPM_RC_KEY",
	0x09D: "TPM_RC_POLICY_FAIL",
	0x09F: "TPM_RC_INTEGRITY",
	0x0A0: "TPM_RC_TICKET",
	0x0A1: "TPM_RC_RESERVED_BITS",
	0x0A2: "TPM_RC_BAD_AUTH",
	0x0A3: "TPM_RC_EXPIRED",
	0x0A4: "TPM_RC_POLICY_CC",
	0x0A5: "TPM_RC_BINDING",
	0x0A6: "TPM_RC_CURVE",
	0x0A7: "TPM_RC_ECC_POINT",
	0x100: "TPM_RC_INITIALIZE",
	0x101: "TPM_RC_FAILURE",
	0x103: "TPM_RC_SEQUENCE",
	0x10B: "TPM_RC_PRIVATE",
	0x119: "TPM_RC_HMAC",
	0x120: "TPM_RC_DISABLED",
	0x121: "TPM_RC_EXCLUSIVE",
	0x124: "TPM_RC_AUTH_TYPE",
	0x125: "TPM_RC_AUTH_MISSING",
	0x126: "TPM_RC_POLICY",
	0x127: "TPM_RC_PCR",
	0x128: "TPM_RC_PCR_CHANGED",
	0x12D: "TPM_RC_UPGRADE",
	0x12E: "TPM_RC_TOO_MANY_CONTEXTS",
	0x12F: "TPM_RC_AUTH_UNAVAILABLE",
	0x130: "TPM_RC_REBOOT",
	0x131: "TPM_RC_UNBALANCED",
	0x142: "TPM_RC_COMMAND_SIZE",
	0x143: "TPM_RC_COMMAND_CODE",
	0x144: "TPM_RC_AUTHSIZE",
	0x145: "TPM_RC_AUTH_CONTEXT",
	0x146: "TPM_RC_NV_RANGE",
	0x147: "TPM_RC_NV_SIZE",
	0x148: "TPM_RC_NV_LOCKED",
	0x149: "TPM_RC_NV_AUTHORIZATION",
	0x14A: "TPM_RC_NV_UNINITIALIZED",
	0x14B: "TPM_RC_NV_SPACE",
	0x14C: "TPM_RC_NV_DEFINED",
	0x150: "TPM_RC_BAD_CONTEXT",
	0x151: "TPM_RC_CPHASH",
	0x152: "TPM_RC_PARENT",
	0x153: "TPM_RC_NEEDS_TEST",
	0x154: "TPM_RC_NO_RESULT",
	0x155: "TPM_RC_SENSITIVE",
	0x901: "TPM_RC_CONTEXT_GAP",
	0x902: "TPM_RC_OBJECT_MEMORY",
	0x903: "TPM_RC_SESSION_MEMORY",
	0x904: "TPM_RC_MEMORY",
	0x905: "TPM_RC_SESSION_HANDLES",
	0x906: "TPM_RC_OBJECT_HANDLES",
	0x907: "TPM_RC_LOCALITY",
	0x908: "TPM_RC_YIELDED",
	0x909: "TPM_RC_CANCELED",
	0x90A: "TPM_RC_TESTING",
	0x920: "TPM_RC_NV_RATE",
	0x921: "TPM_RC_LOCKOUT",
	0x922: "TPM_RC_RETRY",
	0x923: "TPM_RC_NV_UNAVAILABLE",
	0x924: "TPM_RC_NOT_USED",
}

func recordOperation(rec inspect.Record) string {
	if rec.Kind == inspect.RecordLifecycle {
		switch rec.Lifecycle {
		case inspect.LifecycleReset:
			return "Host reset"
		case inspect.LifecycleRestart:
			return "Host restart"
		case inspect.LifecycleClose:
			return "Host close"
		default:
			if rec.Lifecycle != "" {
				return rec.Lifecycle
			}
			return "Lifecycle event"
		}
	}
	if rec.CommandName != "" {
		if strings.HasPrefix(rec.CommandName, "TPM_CC_0x") {
			if name := commandNames[rec.Command]; name != "" {
				return name
			}
		}
		return rec.CommandName
	}
	if name := commandNames[rec.Command]; name != "" {
		return name
	}
	if rec.Command != 0 {
		return fmt.Sprintf("TPM_CC_0x%08X", rec.Command)
	}
	return "Command"
}

func effectLabel(command uint32, kind string) string {
	switch kind {
	case inspect.EffectAllocated:
		return "Allocated"
	case inspect.EffectCreated:
		return "Created (not loaded)"
	case inspect.EffectFlushed:
		return "Flushed"
	case inspect.EffectConsumed:
		return "Policy consumed"
	case inspect.EffectContinued:
		return "Session continued (nonce rotated)"
	case inspect.EffectPolicyDigest:
		return "Policy digest updated"
	case inspect.EffectPCR:
		switch command {
		case 0x13D: // PCR_Reset
			return "PCR reset"
		case 0x182, 0x13C, 0x185: // PCR_Extend, PCR_Event, EventSequenceComplete
			return "PCR extended"
		default:
			return "PCR updated"
		}
	case inspect.EffectNVDefined:
		return "NV defined"
	case inspect.EffectNVUndefined:
		return "NV undefined"
	case inspect.EffectNVWritten:
		return "NV written"
	case inspect.EffectContextSaved:
		return "Context saved"
	case inspect.EffectContextRestored:
		return "Session restored"
	case inspect.EffectContextReleased:
		return "Saved slot released"
	case inspect.EffectNVReadLocked:
		return "NV read locked"
	case inspect.EffectNVWriteLocked:
		return "NV write locked"
	case inspect.EffectShutdownClear:
		return "Shutdown (clear)"
	case inspect.EffectShutdownState:
		return "Shutdown (state)"
	case "":
		return "Effect"
	default:
		return kind
	}
}

func sessionSummary(s inspect.Session, generation uint32) string {
	fields := []string{algLabel(s.Hash)}
	if s.CommandCode != 0 {
		fields = append(fields, recordOperation(inspect.Record{Command: s.CommandCode}))
	}
	if s.PCRCounter != 0 {
		label := fmt.Sprintf("PCR generation %d", s.PCRCounter)
		if s.PCRCounter != generation {
			label += " (changed)"
		}
		fields = append(fields, label)
	}
	if s.Bound {
		fields = append(fields, "bound")
	}
	if s.SymmetricBits != 0 {
		fields = append(fields, fmt.Sprintf("AES-%d CFB", s.SymmetricBits))
	}
	if s.HasCPHash {
		fields = append(fields, "cpHash set")
	}
	if s.HasDeadline {
		fields = append(fields, "deadline set")
	}
	fields = append(fields, policyRestrictions(s)...)
	return strings.Join(fields, " · ")
}

func policyRestrictions(s inspect.Session) []string {
	var fields []string
	if s.Auditing {
		fields = append(fields, yesNo(s.ExclusiveAudit, "Exclusive TPM audit", "TPM audit"))
	}
	if s.RequiresPassword {
		fields = append(fields, "PolicyPassword")
	}
	if s.RequiresAuthValue {
		fields = append(fields, "PolicyAuthValue")
	}
	if s.HasNameHash {
		fields = append(fields, "nameHash set")
	}
	if s.HasParameterHash {
		fields = append(fields, "Command and parameters fixed (pHash)")
	}
	if s.HasTemplateHash {
		fields = append(fields, "templateHash set")
	}
	if s.Locality != 0 {
		fields = append(fields, fmt.Sprintf("Locality 0x%02x", s.Locality))
	}
	if s.RequiresPhysicalPresence {
		fields = append(fields, "Physical presence required")
	}
	if s.ChecksNVWritten {
		fields = append(fields, yesNo(s.NVWritten, "NV must be written", "NV must be unwritten"))
	}
	return fields
}
