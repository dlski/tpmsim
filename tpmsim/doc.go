// Package tpmsim implements an in-process TPM 2.0 for Go tests.
//
// Open exposes the enrollment profile through go-tpm's transport.TPMCloser.
// Builder.Profile with DefaultProfile().WithPlatformCommands() adds measured
// boot, HMAC and protected sessions, persistent objects, contexts, typed NV
// indices and diagnostics. Unsupported commands return TPM_RC_COMMAND_CODE.
//
// Configure time, seed and entropy for tests. The startup-scoped context
// envelope and per-open observation ID use independent system randomness.
// State images include secrets. Inspection and tracing expose detached public
// projections and are disabled unless selected on the builder.
package tpmsim
