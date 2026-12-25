package tpmsim

import (
	"encoding/binary"
	"fmt"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// Only the first Part 3 authorization role can differ from USER in this command set.
type authRole uint8

const (
	roleUSER authRole = iota
	roleADMIN
	roleDUP
)

// command joins the Part 3 wire layout to the action and TPMA_CC metadata.
// auth lists handle positions in session order, starting at zero. Sessions
// after those positions can protect a parameter or audit the command.
type command struct {
	name string
	run  handler

	// Request and response shape. A session handle in the handle area is
	// independent of permission to supply a session in the authorization area.
	handles        int
	auth           []int
	firstRole      authRole
	sessionHandle  int   // one-based handle slot, zero if absent
	noSessions     bool  // Part 3 §5.5 forbids even an auxiliary session
	protection     uint8 // allowed TPM2B directions, selected by session attributes
	responseHandle bool

	extensive bool
	flushed   bool
	writesNV  bool // includes potential updates, e.g. orderly state

	// A policy can name an NV index without being a Part 3 §31 operation.
	nvCommand bool
	nvIndex   func(handles []tpm2.TPMHandle, params []byte) tpm2.TPMHandle

	platform         bool
	mlkem            bool
	digestCommands   bool
	policyExtensions bool
}

func (c command) role(index int) authRole {
	if index == 0 {
		return c.firstRole
	}
	return roleUSER
}

func (c command) enabled(p deviceProfile) bool {
	return (!c.platform || p.platform) && (!c.mlkem || p.families.mlkem) &&
		(!c.digestCommands || p.digestCommands) && (!c.policyExtensions || p.policyExtensions)
}

func commandName(cc tpm2.TPMCC) string {
	if c, ok := commands[cc]; ok {
		return c.name
	}
	return fmt.Sprintf("TPM_CC_0x%08x", uint32(cc))
}

// A handler must finish decoding parameters before its first command-specific
// state change. Return handles and parameters separately for response framing.
type handler func(s *TPM, c *cmdCtx) (handles, params []byte, err error)

// commands is the source of command metadata in TCG Part 3 v185 order.
var commands = map[tpm2.TPMCC]command{
	// §9.3
	tpm2.TPMCCStartup: {
		name:       "TPM2_Startup",
		noSessions: true,
		writesNV:   true,
		run:        cmdStartup,
	},
	// §9.4
	tpm2.TPMCCShutdown: {
		name:     "TPM2_Shutdown",
		writesNV: true,
		run:      cmdShutdown,
	},
	// §10.2
	tpm2.TPMCCSelfTest: {
		name: "TPM2_SelfTest", platform: true,
		writesNV: true,
		run:      cmdSelfTest,
	},
	// §10.3
	tpm2.TPMCCIncrementalSelfTest: {
		name: "TPM2_IncrementalSelfTest", platform: true,
		writesNV: true,
		run:      cmdIncrementalSelfTest,
	},
	// §10.4
	tpm2.TPMCCGetTestResult: {
		name: "TPM2_GetTestResult", platform: true,
		protection: encryptParam,
		run:        cmdGetTestResult,
	},
	// §11.1
	tpm2.TPMCCStartAuthSession: {
		name:    "TPM2_StartAuthSession",
		handles: 2, responseHandle: true,
		protection: decryptParam | encryptParam,
		run:        cmdStartAuthSession,
	},
	// §11.2
	tpm2.TPMCCPolicyRestart: {
		name: "TPM2_PolicyRestart", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyRestart,
	},
	// §12.1
	tpm2.TPMCCCreate: {
		name:    "TPM2_Create",
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdCreate,
	},
	// §12.2
	tpm2.TPMCCLoad: {
		name:    "TPM2_Load",
		handles: 1, auth: []int{0}, responseHandle: true,
		protection: decryptParam | encryptParam,
		run:        cmdLoad,
	},
	// §12.3
	tpm2.TPMCCLoadExternal: {
		name: "TPM2_LoadExternal", platform: true,
		responseHandle: true,
		protection:     decryptParam | encryptParam,
		run:            cmdLoadExternal,
	},
	// §12.4
	tpm2.TPMCCReadPublic: {
		name:       "TPM2_ReadPublic",
		handles:    1,
		protection: encryptParam,
		run:        cmdReadPublic,
	},
	// §12.5
	tpm2.TPMCCActivateCredential: {
		name:    "TPM2_ActivateCredential",
		handles: 2, auth: []int{0, 1}, firstRole: roleADMIN,
		protection: decryptParam | encryptParam,
		run:        cmdActivateCredential,
	},
	// §12.6
	tpm2.TPMCCMakeCredential: {
		name: "TPM2_MakeCredential", platform: true,
		handles:    1,
		protection: decryptParam | encryptParam,
		run:        cmdMakeCredential,
	},
	// §12.7
	tpm2.TPMCCUnseal: {
		name: "TPM2_Unseal", platform: true,
		handles: 1, auth: []int{0},
		protection: encryptParam,
		run:        cmdUnseal,
	},
	// §12.8
	tpm2.TPMCCObjectChangeAuth: {
		name: "TPM2_ObjectChangeAuth", platform: true,
		handles: 2, auth: []int{0}, firstRole: roleADMIN,
		protection: decryptParam | encryptParam,
		run:        cmdObjectChangeAuth,
	},
	// §13.1
	tpm2.TPMCCDuplicate: {
		name: "TPM2_Duplicate", platform: true,
		handles: 2, auth: []int{0}, firstRole: roleDUP,
		protection: decryptParam | encryptParam,
		run:        cmdDuplicate,
	},
	// §13.3
	tpm2.TPMCCImport: {
		name: "TPM2_Import", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdImport,
	},
	// §14.2
	tpm2.TPMCCRSAEncrypt: {
		name: "TPM2_RSA_Encrypt", platform: true,
		handles:    1,
		protection: decryptParam | encryptParam,
		run:        cmdRSAEncrypt,
	},
	// §14.3
	tpm2.TPMCCRSADecrypt: {
		name: "TPM2_RSA_Decrypt", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdRSADecrypt,
	},
	// §14.4
	tpm2.TPMCCECDHKeyGen: {
		name: "TPM2_ECDH_KeyGen", platform: true,
		handles:    1,
		protection: encryptParam,
		run:        cmdECDHKeyGen,
	},
	// §14.5
	tpm2.TPMCCECDHZGen: {
		name: "TPM2_ECDH_ZGen", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdECDHZGen,
	},
	// §14.6
	tpm2.TPMCCECCParameters: {
		name: "TPM2_ECC_Parameters", platform: true,
		run: cmdECCParameters,
	},
	// §14.10
	mlkem768.CCEncapsulate: {
		name: "TPM2_Encapsulate", platform: true, mlkem: true,
		handles: 1, protection: encryptParam,
		run: cmdEncapsulate,
	},
	// §14.11
	mlkem768.CCDecapsulate: {
		name: "TPM2_Decapsulate", platform: true, mlkem: true,
		handles: 1, auth: []int{0}, protection: decryptParam | encryptParam,
		run: cmdDecapsulate,
	},
	// §15.4
	tpm2.TPMCCHash: {
		name:       "TPM2_Hash",
		protection: decryptParam | encryptParam,
		run:        cmdHash,
	},
	// §15.5
	tpm2.TPMCCMAC: {
		name: "TPM2_HMAC", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdHMAC,
	},
	// §16.1
	tpm2.TPMCCGetRandom: {
		name: "TPM2_GetRandom", platform: true,
		protection: encryptParam,
		run:        cmdGetRandom,
	},
	// §16.2
	tpm2.TPMCCStirRandom: {
		name: "TPM2_StirRandom", platform: true,
		protection: decryptParam,
		writesNV:   true,
		run:        cmdStirRandom,
	},
	// §17.2
	tpm2.TPMCCMACStart: {
		name: "TPM2_HMAC_Start", platform: true,
		handles: 1, auth: []int{0}, responseHandle: true,
		protection: decryptParam,
		run:        cmdHMACStart,
	},
	// §17.4
	tpm2.TPMCCHashSequenceStart: {
		name: "TPM2_HashSequenceStart", platform: true,
		responseHandle: true,
		protection:     decryptParam,
		run:            cmdHashSequenceStart,
	},
	// §17.7
	tpm2.TPMCCSequenceUpdate: {
		name: "TPM2_SequenceUpdate", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam,
		run:        cmdSequenceUpdate,
	},
	// §17.8
	tpm2.TPMCCSequenceComplete: {
		name: "TPM2_SequenceComplete", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		flushed:    true,
		run:        cmdSequenceComplete,
	},
	// §17.9
	tpm2.TPMCCEventSequenceComplete: {
		name: "TPM2_EventSequenceComplete", platform: true,
		handles: 2, auth: []int{0, 1},
		protection: decryptParam,
		writesNV:   true, flushed: true,
		run: cmdEventSequenceComplete,
	},
	// §18.2
	tpm2.TPMCCCertify: {
		name:    "TPM2_Certify",
		handles: 2, auth: []int{0, 1}, firstRole: roleADMIN,
		protection: decryptParam | encryptParam,
		run:        cmdCertify,
	},
	// §18.3
	tpm2.TPMCCCertifyCreation: {
		name: "TPM2_CertifyCreation", platform: true,
		handles: 2, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdCertifyCreation,
	},
	// §18.4
	tpm2.TPMCCQuote: {
		name:    "TPM2_Quote",
		handles: 1, auth: []int{0},
		protection: decryptParam | encryptParam,
		run:        cmdQuote,
	},
	// §18.5
	tpm2.TPMCCGetSessionAuditDigest: {
		name: "TPM2_GetSessionAuditDigest", platform: true,
		handles: 3, auth: []int{0, 1},
		sessionHandle: 3, protection: decryptParam | encryptParam,
		run: cmdGetSessionAuditDigest,
	},
	// §18.6
	tpm2.TPMCCGetCommandAuditDigest: {
		name: "TPM2_GetCommandAuditDigest", platform: true, writesNV: true,
		handles: 2, auth: []int{0, 1},
		protection: decryptParam | encryptParam,
		run:        cmdGetCommandAuditDigest,
	},
	// §18.7
	tpm2.TPMCCGetTime: {
		name: "TPM2_GetTime", platform: true,
		handles: 2, auth: []int{0, 1},
		protection: decryptParam | encryptParam,
		run:        cmdGetTime,
	},
	// §20.2
	tpm2.TPMCCVerifySignature: {
		name: "TPM2_VerifySignature", platform: true,
		handles:    1,
		protection: decryptParam,
		run:        cmdVerifySignature,
	},
	// §20.4
	wire.CCVerifyDigestSignature: {
		name: "TPM2_VerifyDigestSignature", platform: true, digestCommands: true,
		handles:    1,
		protection: decryptParam,
		run:        cmdVerifyDigestSignature,
	},
	// §20.5
	tpm2.TPMCCSign: {
		name:    "TPM2_Sign",
		handles: 1, auth: []int{0},
		protection: decryptParam,
		run:        cmdSign,
	},
	// §20.7
	wire.CCSignDigest: {
		name: "TPM2_SignDigest", platform: true, digestCommands: true,
		handles: 1, auth: []int{0},
		protection: decryptParam,
		run:        cmdSignDigest,
	},
	// §21.2
	tpm2.TPMCCSetCommandCodeAuditStatus: {
		name: "TPM2_SetCommandCodeAuditStatus", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdSetCommandCodeAuditStatus,
	},
	// §22.2
	tpm2.TPMCCPCRExtend: {
		name:    "TPM2_PCR_Extend",
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdPCRExtend,
	},
	// §22.3
	tpm2.TPMCCPCREvent: {
		name: "TPM2_PCR_Event", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		run:        cmdPCREvent,
	},
	// §22.4
	tpm2.TPMCCPCRRead: {
		name: "TPM2_PCR_Read",
		run:  cmdPCRRead,
	},
	// §22.5
	tpm2.TPMCCPCRAllocate: {
		name: "TPM2_PCR_Allocate", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdPCRAllocate,
	},
	// §22.6
	tpm2.TPMCCPCRSetAuthPolicy: {
		name: "TPM2_PCR_SetAuthPolicy", platform: true,
		handles: 1, auth: []int{0}, protection: decryptParam,
		writesNV: true,
		run:      cmdPCRSetAuthPolicy,
	},
	// §22.7
	tpm2.TPMCCPCRSetAuthValue: {
		name: "TPM2_PCR_SetAuthValue", platform: true,
		handles: 1, auth: []int{0}, protection: decryptParam,
		run: cmdPCRSetAuthValue,
	},
	// §22.8
	tpm2.TPMCCPCRReset: {
		name: "TPM2_PCR_Reset", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdPCRReset,
	},
	// §23.3
	tpm2.TPMCCPolicySigned: {
		name: "TPM2_PolicySigned", platform: true,
		handles:       2,
		sessionHandle: 2, protection: decryptParam | encryptParam,
		run: cmdPolicySigned,
	},
	// §23.4
	tpm2.TPMCCPolicySecret: {
		name:    "TPM2_PolicySecret",
		handles: 2, auth: []int{0},
		sessionHandle: 2, protection: decryptParam | encryptParam,
		run: cmdPolicySecret,
	},
	// §23.5
	tpm2.TPMCCPolicyTicket: {
		name: "TPM2_PolicyTicket", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyTicket,
	},
	// §23.6
	tpm2.TPMCCPolicyOR: {
		name: "TPM2_PolicyOR", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyOR,
	},
	// §23.7
	tpm2.TPMCCPolicyPCR: {
		name: "TPM2_PolicyPCR", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyPCR,
	},
	// §23.8
	tpm2.TPMCCPolicyLocality: {
		name: "TPM2_PolicyLocality", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyLocality,
	},
	// §23.9
	tpm2.TPMCCPolicyNV: {
		name: "TPM2_PolicyNV", platform: true,
		handles: 3, auth: []int{0},
		sessionHandle: 3, protection: decryptParam,
		nvIndex: nvIndexHandle,
		run:     cmdPolicyNV,
	},
	// §23.10
	tpm2.TPMCCPolicyCounterTimer: {
		name: "TPM2_PolicyCounterTimer", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyCounterTimer,
	},
	// §23.11
	tpm2.TPMCCPolicyCommandCode: {
		name: "TPM2_PolicyCommandCode", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyCommandCode,
	},
	// §23.12
	tpm2.TPMCCPolicyPhysicalPresence: {
		name: "TPM2_PolicyPhysicalPresence", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyPhysicalPresence,
	},
	// §23.13
	tpm2.TPMCCPolicyCpHash: {
		name: "TPM2_PolicyCpHash", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyCpHash,
	},
	// §23.14
	tpm2.TPMCCPolicyNameHash: {
		name: "TPM2_PolicyNameHash", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyNameHash,
	},
	// §23.15
	tpm2.TPMCCPolicyDuplicationSelect: {
		name: "TPM2_PolicyDuplicationSelect", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyDuplicationSelect,
	},
	// §23.16
	tpm2.TPMCCPolicyAuthorize: {
		name: "TPM2_PolicyAuthorize", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyAuthorize,
	},
	// §23.17
	tpm2.TPMCCPolicyAuthValue: {
		name: "TPM2_PolicyAuthValue", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyAuthValue,
	},
	// §23.18
	tpm2.TPMCCPolicyPassword: {
		name: "TPM2_PolicyPassword", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyPassword,
	},
	// §23.19
	tpm2.TPMCCPolicyGetDigest: {
		name:          "TPM2_PolicyGetDigest",
		handles:       1,
		sessionHandle: 1, protection: encryptParam,
		run: cmdPolicyGetDigest,
	},
	// §23.20
	tpm2.TPMCCPolicyNvWritten: {
		name: "TPM2_PolicyNvWritten", platform: true,
		handles:       1,
		sessionHandle: 1,
		run:           cmdPolicyNVWritten,
	},
	// §23.21
	tpm2.TPMCCPolicyTemplate: {
		name: "TPM2_PolicyTemplate", platform: true,
		handles:       1,
		sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyTemplate,
	},
	// §23.22
	tpm2.TPMCCPolicyAuthorizeNV: {
		name: "TPM2_PolicyAuthorizeNV", platform: true,
		handles: 3, auth: []int{0},
		sessionHandle: 3,
		nvIndex:       nvIndexHandle,
		run:           cmdPolicyAuthorizeNV,
	},
	// §23.23
	wire.CCPolicyCapability: {
		name: "TPM2_PolicyCapability", platform: true, policyExtensions: true,
		handles: 1, sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyCapability,
	},
	// §23.24
	wire.CCPolicyParameters: {
		name: "TPM2_PolicyParameters", platform: true, policyExtensions: true,
		handles: 1, sessionHandle: 1, protection: decryptParam,
		run: cmdPolicyParameters,
	},
	// §24.1
	tpm2.TPMCCCreatePrimary: {
		name:    "TPM2_CreatePrimary",
		handles: 1, auth: []int{0}, responseHandle: true,
		protection: decryptParam | encryptParam,
		run:        cmdCreatePrimary,
	},
	// §24.2
	tpm2.TPMCCHierarchyControl: {
		name: "TPM2_HierarchyControl", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true, extensive: true,
		run: cmdHierarchyControl,
	},
	// §24.3
	tpm2.TPMCCSetPrimaryPolicy: {
		name: "TPM2_SetPrimaryPolicy", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		run:        cmdSetPrimaryPolicy,
	},
	// §24.6
	tpm2.TPMCCClear: {
		name: "TPM2_Clear", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true, extensive: true,
		run: cmdClear,
	},
	// §24.7
	tpm2.TPMCCClearControl: {
		name: "TPM2_ClearControl", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdClearControl,
	},
	// §24.8
	tpm2.TPMCCHierarchyChanegAuth: {
		name: "TPM2_HierarchyChangeAuth", platform: true,
		handles: 1, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		run:        cmdHierarchyChangeAuth,
	},
	// §25.2
	tpm2.TPMCCDictionaryAttackLockReset: {
		name:    "TPM2_DictionaryAttackLockReset",
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdDictionaryAttackLockReset,
	},
	// §25.3
	tpm2.TPMCCDictionaryAttackParameters: {
		name: "TPM2_DictionaryAttackParameters", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdDictionaryAttackParameters,
	},
	// §28.2
	tpm2.TPMCCContextSave: {
		name: "TPM2_ContextSave", platform: true,
		handles:       1,
		sessionHandle: 1, noSessions: true,
		run: cmdContextSave,
	},
	// §28.3
	tpm2.TPMCCContextLoad: {
		name: "TPM2_ContextLoad", platform: true,
		responseHandle: true,
		noSessions:     true,
		run:            cmdContextLoad,
	},
	// §28.4
	tpm2.TPMCCFlushContext: {
		name:       "TPM2_FlushContext",
		noSessions: true,
		run:        cmdFlushContext,
	},
	// §28.5
	tpm2.TPMCCEvictControl: {
		name: "TPM2_EvictControl", platform: true,
		handles: 2, auth: []int{0},
		writesNV: true,
		run:      cmdEvictControl,
	},
	// §29.1
	tpm2.TPMCCReadClock: {
		name: "TPM2_ReadClock", platform: true,
		run: cmdReadClock,
	},
	// §29.2
	tpm2.TPMCCClockSet: {
		name: "TPM2_ClockSet", platform: true,
		handles: 1, auth: []int{0},
		writesNV: true,
		run:      cmdClockSet,
	},
	// §29.3
	tpm2.TPMCCClockRateAdjust: {
		name: "TPM2_ClockRateAdjust", platform: true,
		handles: 1, auth: []int{0},
		run: cmdClockRateAdjust,
	},
	// §30.2
	tpm2.TPMCCGetCapability: {
		name: "TPM2_GetCapability",
		run:  cmdGetCapability,
	},
	// §30.3
	tpm2.TPMCCTestParms: {
		name: "TPM2_TestParms", platform: true,
		run: cmdTestParms,
	},
	// §31.3
	tpm2.TPMCCNVDefineSpace: {
		name:    "TPM2_NV_DefineSpace",
		handles: 1, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		nvCommand:  true, nvIndex: nvDefineIndex,
		run: cmdNVDefineSpace,
	},
	// §31.4
	tpm2.TPMCCNVUndefineSpace: {
		name:    "TPM2_NV_UndefineSpace",
		handles: 2, auth: []int{0},
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexHandle,
		run: cmdNVUndefineSpace,
	},
	// §31.5
	tpm2.TPMCCNVUndefineSpaceSpecial: {
		name: "TPM2_NV_UndefineSpaceSpecial", platform: true,
		handles: 2, auth: []int{0, 1}, firstRole: roleADMIN,
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexFirst,
		run: cmdNVUndefineSpaceSpecial,
	},
	// §31.6
	tpm2.TPMCCNVReadPublic: {
		name:       "TPM2_NV_ReadPublic",
		handles:    1,
		protection: encryptParam,
		nvCommand:  true, nvIndex: nvIndexFirst,
		run: cmdNVReadPublic,
	},
	// §31.7
	tpm2.TPMCCNVWrite: {
		name:    "TPM2_NV_Write",
		handles: 2, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		nvCommand:  true, nvIndex: nvIndexHandle,
		run: cmdNVWrite,
	},
	// §31.8
	tpm2.TPMCCNVIncrement: {
		name: "TPM2_NV_Increment", platform: true,
		handles: 2, auth: []int{0},
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexHandle,
		run: cmdNVIncrement,
	},
	// §31.9
	tpm2.TPMCCNVExtend: {
		name: "TPM2_NV_Extend", platform: true,
		handles: 2, auth: []int{0},
		protection: decryptParam,
		writesNV:   true,
		nvCommand:  true, nvIndex: nvIndexHandle,
		run: cmdNVExtend,
	},
	// §31.10
	tpm2.TPMCCNVSetBits: {
		name: "TPM2_NV_SetBits", platform: true,
		handles: 2, auth: []int{0},
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexHandle,
		run: cmdNVSetBits,
	},
	// §31.11
	tpm2.TPMCCNVWriteLock: {
		name: "TPM2_NV_WriteLock", platform: true,
		handles: 2, auth: []int{0},
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexHandle,
		run: cmdNVWriteLock,
	},
	// §31.12
	tpm2.TPMCCNVGlobalWriteLock: {
		name: "TPM2_NV_GlobalWriteLock", platform: true,
		handles: 1, auth: []int{0},
		writesNV:  true,
		nvCommand: true,
		run:       cmdNVGlobalWriteLock,
	},
	// §31.13
	tpm2.TPMCCNVRead: {
		name:    "TPM2_NV_Read",
		handles: 2, auth: []int{0},
		protection: encryptParam,
		nvCommand:  true, nvIndex: nvIndexHandle,
		run: cmdNVRead,
	},
	// §31.14
	tpm2.TPMCCNVReadLock: {
		name: "TPM2_NV_ReadLock", platform: true,
		handles: 2, auth: []int{0},
		writesNV:  true,
		nvCommand: true, nvIndex: nvIndexHandle,
		run: cmdNVReadLock,
	},
	// §31.15
	tpm2.TPMCCNVChangeAuth: {
		name: "TPM2_NV_ChangeAuth", platform: true,
		handles: 1, auth: []int{0}, firstRole: roleADMIN,
		protection: decryptParam,
		writesNV:   true,
		nvCommand:  true, nvIndex: nvIndexFirst,
		run: cmdNVChangeAuth,
	},
	// §31.16
	tpm2.TPMCCNVCertify: {
		name: "TPM2_NV_Certify", platform: true,
		handles: 3, auth: []int{0, 1},
		protection: decryptParam | encryptParam,
		nvCommand:  true, nvIndex: nvIndexThird,
		run: cmdNVCertify,
	},
}

// nvIndexHandle returns the NV index of a command that names it as its second
// handle, following authHandle.
func nvIndexHandle(handles []tpm2.TPMHandle, _ []byte) tpm2.TPMHandle {
	if len(handles) > 1 {
		return handles[1]
	}
	return 0
}

// nvIndexFirst returns the NV index of a command that names it as its first
// handle: TPM2_NV_ReadPublic.
func nvIndexFirst(handles []tpm2.TPMHandle, _ []byte) tpm2.TPMHandle {
	if len(handles) > 0 {
		return handles[0]
	}
	return 0
}

// NV_Certify has a signing key before authHandle and nvIndex.
func nvIndexThird(handles []tpm2.TPMHandle, _ []byte) tpm2.TPMHandle {
	if len(handles) > 2 {
		return handles[2]
	}
	return 0
}

func nvDefineIndex(_ []tpm2.TPMHandle, params []byte) tpm2.TPMHandle {
	// auth (TPM2B) then publicInfo (TPM2B_NV_PUBLIC): size, nvIndex, ...
	r := wire.NewReader(params)
	r.TPM2B()
	n := int(r.U16())
	if r.Err() != nil || n < 4 {
		return 0
	}
	b := r.Take(4)
	if b == nil {
		return 0
	}
	return tpm2.TPMHandle(binary.BigEndian.Uint32(b))
}
