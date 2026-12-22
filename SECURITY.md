# Security boundary

This module simulates a device in the caller's process. Use synthetic data, disposable endorsement roots and test keys. Anyone with access to the process or its saved state can recover secrets or replace state. Never enroll these credentials as hardware identities.

- Keep private images, seeds, signing keys and sealed payloads out of logs, issues and source control. Open images only from a trusted source. Use private directories and check save errors.
- Treat EKCA and supplied signers as privileged test objects. Their live certificate and key values must remain read-only.
- Snapshots and traces omit secret payloads. Public identifiers and activity can still be sensitive. The ring is bounded and unsigned.
- Run the simulator inside a trusted test process. A network service would need its own access control, resource limits and isolation.

For a suspected security issue use the hosting repository's private reporting channel when enabled. Send a version, a minimal synthetic reproducer and the expected behavior. Keep unpublished details and credentials out of public issues.
