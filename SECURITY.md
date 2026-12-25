# Security boundary

**For anyone running tests, saving a device or sharing a trace.** Use synthetic credentials. The simulated TPM runs inside your process. Anyone with access to that process or a state image can recover secrets or replace state. Never enroll these credentials as hardware identities.

- **Saving a device.** Store images in a private directory. Load only trusted images and check the error from `Close`. Keep images, seeds, signing keys and sealed payloads out of logs, issues and source control.
- **Issuing test certificates.** Use a disposable certificate authority. Treat the live certificates and signers you supply through `WithEKCA` as read-only.
- **Sharing a trace.** Snapshots and traces omit secret payloads. Review public identifiers and activity before sharing. Trace history is bounded and unsigned.
- **Opening the viewer.** Keep it on a trusted loopback connection. The viewer has no authentication. A network service would need its own access controls, resource limits and isolation.

For a suspected security issue use the hosting repository's private reporting channel when enabled. Send a version, a minimal synthetic reproducer and the expected behavior. Keep unpublished details and credentials out of public issues.
