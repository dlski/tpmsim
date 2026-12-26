package tpmaudit

import "fmt"

type rcSelector struct {
	kind string
	pos  int
}

type rcDetails struct {
	base     uint32
	name     string
	selector rcSelector
	known    bool
}

// decodeRC separates FMT0 codes, FMT1 base codes and selectors, and warnings.
// Bit 7 identifies FMT1; for those codes bit 6 marks a parameter position and
// bit 11 a session position. Handle and parameter positions use bits 11:8.
// Unknown or malformed combinations stay unknown.
func decodeRC(rc uint32) rcDetails {
	if rc == 0 {
		return rcDetails{base: 0, name: rcNames[0], known: true}
	}
	if rc > 0xFFF {
		return rcDetails{}
	}
	if rc&0x80 == 0 {
		switch {
		case rc >= 0x910 && rc <= 0x916:
			return rcDetails{base: rc, name: fmt.Sprintf("TPM_RC_REFERENCE_H%d", rc-0x910), known: true}
		case rc >= 0x918 && rc <= 0x91E:
			return rcDetails{base: rc, name: fmt.Sprintf("TPM_RC_REFERENCE_S%d", rc-0x918), known: true}
		}
		if name, ok := rcNames[rc]; ok {
			return rcDetails{base: rc, name: name, known: true}
		}
		return rcDetails{}
	}
	base := rc & 0xBF
	name, ok := rcNames[base]
	if !ok {
		return rcDetails{}
	}
	d := rcDetails{base: base, name: name, known: true}
	switch {
	case rc&0x40 != 0:
		n := int((rc >> 8) & 0xF)
		if n == 0 {
			return rcDetails{}
		}
		d.selector = rcSelector{kind: "parameter", pos: n}
	case rc&0x800 != 0:
		n := int((rc >> 8) & 0x7)
		if n == 0 {
			return rcDetails{}
		}
		d.selector = rcSelector{kind: "session", pos: n}
	default:
		if n := int((rc >> 8) & 0xF); n != 0 {
			d.selector = rcSelector{kind: "handle", pos: n}
		}
	}
	return d
}

func rcLabel(rc uint32) string {
	d := decodeRC(rc)
	if !d.known {
		return fmt.Sprintf("TPM_RC_0x%03X", rc)
	}
	if d.selector.kind == "" {
		return d.name
	}
	return fmt.Sprintf("%s · %s %d", d.name, d.selector.kind, d.selector.pos)
}

// These are checks a developer can make with the available trace. An RC
// alone cannot identify the exact credential, policy or input that caused it.
var refusalHints = map[string]string{
	"TPM_RC_AUTH_FAIL":        "Check the credential and session HMAC. A failure can count toward lockout.",
	"TPM_RC_BAD_AUTH":         "Check the credential and session HMAC. This failure is without dictionary-attack consequences.",
	"TPM_RC_AUTH_MISSING":     "Supply authorization for each required handle in the command table.",
	"TPM_RC_AUTH_CONTEXT":     "This command does not allow an authorization area.",
	"TPM_RC_AUTH_TYPE":        "Check the authorization role for this handle.",
	"TPM_RC_AUTH_UNAVAILABLE": "The entity has no usable authorization value or policy for this operation.",
	"TPM_RC_POLICY_FAIL":      "Compare the policy digest and deferred assertions with the authorized object or index.",
	"TPM_RC_POLICY_CC":        "The policy restricts the command code. Check PolicyCommandCode.",
	"TPM_RC_POLICY":           "A policy condition failed. Check the assertions in this session.",
	"TPM_RC_PP":               "The policy or operation requires physical presence. This device has no asserted presence signal.",
	"TPM_RC_CPHASH":           "Check for an earlier conflicting command or Name restriction.",
	"TPM_RC_LOCKOUT":          "Dictionary-attack lockout is active. Check recovery settings and earlier failures.",
	"TPM_RC_PCR_CHANGED":      "PCRs changed during the policy. Read the selected banks and re-evaluate the assertions.",
	"TPM_RC_PCR":              "Check the selected PCR banks and whether the operation is allowed for this register.",
	"TPM_RC_NV_LOCKED":        "The index is locked. Check which read or write lock applies.",
	"TPM_RC_NV_RANGE":         "Check the NV data range against the index size or counter limit.",
	"TPM_RC_NV_SIZE":          "Check the declared index size against the NV type and profile.",
	"TPM_RC_NV_AUTHORIZATION": "The authority lacks permission for this NV operation. Check the index attributes.",
	"TPM_RC_NV_UNINITIALIZED": "The index has no written value. Check WRITTEN and the last startup.",
	"TPM_RC_NV_DEFINED":       "The index already exists. Read its public area and check the handle.",
	"TPM_RC_NV_RATE":          "NV access is temporarily rate-limited.",
	"TPM_RC_NV_UNAVAILABLE":   "NV storage is currently unavailable.",
	"TPM_RC_SIGNATURE":        "Check the signing key, signature and signed data.",
	"TPM_RC_SIZE":             "Check the encoded size and any trailing bytes.",
	"TPM_RC_COMMAND_SIZE":     "Check the frame length against the command header and required fields.",
	"TPM_RC_COMMAND_CODE":     "Check the enabled command profile and the command code.",
	"TPM_RC_AUTHSIZE":         "Check the authorization area size and session layout.",
	"TPM_RC_INSUFFICIENT":     "The input ended before all required fields were read.",
	"TPM_RC_VALUE":            "A value is not valid for this command. Check the allowed range or handle type.",
	"TPM_RC_RANGE":            "Check the allowed range of the requested operation.",
	"TPM_RC_HANDLE":           "The handle may be undefined, disabled or not loaded. Check its type and lifetime.",
	"TPM_RC_TYPE":             "Check the type selector against the command table.",
	"TPM_RC_ATTRIBUTES":       "Check the attributes and their allowed combinations.",
	"TPM_RC_HIERARCHY":        "Check the hierarchy and its enabled state.",
	"TPM_RC_DISABLED":         "Check which hierarchy or feature is disabled.",
	"TPM_RC_INITIALIZE":       "Check the order of Startup and Shutdown in the trace.",
	"TPM_RC_MEMORY":           "Check available TPM storage and loaded resources.",
	"TPM_RC_OBJECT_MEMORY":    "Check the transient object slots and earlier FlushContext operations.",
	"TPM_RC_SESSION_MEMORY":   "Check the loaded sessions and saved contexts.",
	"TPM_RC_SEQUENCE":         "Check the sequence type and whether it has already completed.",
}

func pcrAuthFailure(command, rc uint32) bool {
	return rc == 0x124 && pcrHandleCommand(command)
}

func refusalReason(command, rc uint32, changed bool) string {
	d := decodeRC(rc)
	reason := refusalHints[d.name]
	switch {
	case pcrAuthFailure(command, rc):
		reason = "Check the PCR authorization group. When a group policy is set, use a policy session for the PCR."
	case command == 0x17D && rc == 0x1D5:
		reason = "Parameter 1 (data). Check the encoded length against TPM_PT_INPUT_BUFFER. Use a hash sequence for longer input."
	case command == 0x17D && rc == 0x3C4:
		reason = "Parameter 3 (hierarchy). Choose owner, endorsement or platform for a ticket, or NULL for a digest only."
	case (command == 0x15D || command == 0x1A6) && rc == 0x3E0:
		reason = "Parameter 3 (validation). Check the ticket from Hash or SequenceComplete on this TPM, the digest and the issuing hierarchy’s enabled state."
	case command == 0x184 && rc == 0x3D5:
		reason = "Parameter 3 (size). Allow room for the signature and sessions. Reduce the range or set size and offset to zero to certify a digest of the entire index."
	case d.base >= 0x910 && d.base <= 0x916:
		reason = fmt.Sprintf("Handle %d is not loaded. Check earlier flushes and resets.", d.base-0x910+1)
	case d.base >= 0x918 && d.base <= 0x91e:
		reason = fmt.Sprintf("Authorization session %d is not loaded. Check when it was saved or closed.", d.base-0x918+1)
	case reason != "" && d.selector.kind != "":
		label := "Handle"
		switch d.selector.kind {
		case "parameter":
			label = "Parameter"
		case "session":
			label = "Authorization session"
		}
		reason = fmt.Sprintf("%s %d. %s", label, d.selector.pos, reason)
	}
	if changed {
		if reason != "" {
			reason += " "
		}
		reason += "The trace recorded state changes. Check the effects before retrying."
	}
	return reason
}
