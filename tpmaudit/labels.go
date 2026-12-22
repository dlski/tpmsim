package tpmaudit

import (
	"fmt"

	"strconv"

	"example.org/tpmsim/inspect"
)

func formatHandle(h uint32) string { return fmt.Sprintf("0x%08X", h) }
func formatHandleOr(h uint32, empty string) string {
	if h == 0 {
		return empty
	}
	return formatHandle(h)
}
func formatIndex(h uint32) string { return fmt.Sprintf("0x%08X", h) }
func formatRC(rc uint32) string   { return fmt.Sprintf("0x%03X", rc) }

func formatLifetime(n uint64) string {
	if n == 0 {
		return "—"
	}
	return "#" + strconv.FormatUint(n, 10)
}
func formatLifetimeOrEmpty(n uint64) string {
	if n == 0 {
		return ""
	}
	return formatLifetime(n)
}
func lifetimeNote(n uint64) string {
	if n == 0 {
		return "No per-instance lifetime (permanent handle, password session, or not recorded)."
	}
	return "Observation lifetime assigned on installation for this open instance."
}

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
func shortHexBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 8 {
		return fmt.Sprintf("%x…", b[:8])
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

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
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
	default:
		return fmt.Sprintf("Type 0x%04X", t)
	}
}

func schemeLabel(scheme, hash uint16) string {
	if scheme == 0 || scheme == 0x0010 {
		return "None"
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

var commandNames = map[uint32]string{
	0x120: "TPM2_EvictControl",
	0x121: "TPM2_HierarchyControl",
	0x122: "TPM2_NV_UndefineSpace",
	0x124: "TPM2_ChangeEPS",
	0x125: "TPM2_ChangePPS",
	0x126: "TPM2_Clear",
	0x127: "TPM2_ClearControl",
	0x128: "TPM2_ClockSet",
	0x129: "TPM2_HierarchyChangeAuth",
	0x12A: "TPM2_NV_DefineSpace",
	0x12B: "TPM2_PCR_Allocate",
	0x12C: "TPM2_PCR_SetAuthPolicy",
	0x12D: "TPM2_PP_Commands",
	0x12E: "TPM2_SetPrimaryPolicy",
	0x12F: "TPM2_FieldUpgradeStart",
	0x130: "TPM2_ClockRateAdjust",
	0x131: "TPM2_CreatePrimary",
	0x137: "TPM2_NV_Write",
	0x139: "TPM2_DictionaryAttackLockReset",
	0x13A: "TPM2_DictionaryAttackParameters",
	0x141: "TPM2_FieldUpgradeData",
	0x142: "TPM2_IncrementalSelfTest",
	0x143: "TPM2_SelfTest",
	0x144: "TPM2_Startup",
	0x145: "TPM2_Shutdown",
	0x147: "TPM2_ActivateCredential",
	0x148: "TPM2_Certify",
	0x14E: "TPM2_NV_Read",
	0x151: "TPM2_PolicySecret",
	0x153: "TPM2_Create",
	0x157: "TPM2_Load",
	0x158: "TPM2_Quote",
	0x15D: "TPM2_Sign",
	0x15E: "TPM2_Unseal",
	0x161: "TPM2_ContextLoad",
	0x162: "TPM2_ContextSave",
	0x165: "TPM2_FlushContext",
	0x169: "TPM2_NV_ReadPublic",
	0x16C: "TPM2_PolicyCommandCode",
	0x173: "TPM2_ReadPublic",
	0x176: "TPM2_StartAuthSession",
	0x17A: "TPM2_GetCapability",
	0x17B: "TPM2_GetRandom",
	0x17C: "TPM2_GetTestResult",
	0x17D: "TPM2_Hash",
	0x17E: "TPM2_PCR_Read",
	0x17F: "TPM2_PolicyPCR",
	0x180: "TPM2_PolicyRestart",
	0x181: "TPM2_ReadClock",
	0x182: "TPM2_PCR_Extend",
	0x189: "TPM2_PolicyGetDigest",
	0x18A: "TPM2_TestParms",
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

func rcLabel(rc uint32) string {
	if rc >= 0x910 && rc <= 0x917 {
		return fmt.Sprintf("TPM_RC_REFERENCE_H%d", rc-0x910)
	}
	if rc >= 0x918 && rc <= 0x91F {
		return fmt.Sprintf("TPM_RC_REFERENCE_S%d", rc-0x918)
	}
	if name, ok := rcNames[rc]; ok {
		return name
	}
	base := rc & 0xBF
	if name, ok := rcNames[base]; ok {
		return name
	}
	return fmt.Sprintf("TPM_RC_0x%03X", rc)
}
