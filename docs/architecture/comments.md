# Comments that help a reviewer

**For Go authors and reviewers deciding whether a comment earns its place.** Ask what a reader would miss if it disappeared. Keep a contract, a useful specification reference or the reason a plausible edit would break behavior. Skip narration of obvious code. A private function can stand on its own.

## Put the explanation where it stays true

A package comment gives a newcomer the purpose and boundaries. Public Go documentation tells a caller how to use the API, including relevant defaults, ownership, failure effects and lifetimes. Inside the implementation, place an invariant on the type that maintains it and an ordering decision beside the affected operations. Explain a shared rule once at its owner.

For example, the [viewer handler](../../tpmaudit/handler.go) needs a root mount because it uses root-relative URLs. That belongs in its public contract. A private setter that simply assigns a boolean usually needs no explanation.

## Describe the local contract

In [hierarchy state](../../tpmsim/hierarchy.go), saying “the caller validates the handle” makes a claim about every caller. Express the input requirement and the ownership transfer directly.

```go
// setAuth requires a valid persistent hierarchy handle and a normalized authValue.
// It takes ownership of auth.
```

Name a library when it identifies a public interface or when a particular behavior matters. For example, the [credential change test](../../tpmsim/conformance/credential_response_test.go) relies on go-tpm reading the original authorization buffer during response validation. Explain that dependency where the test switches credentials. Routine calls need no narration. Where a critical assumption can be enforced simply with a type or check, prefer that protection. Back consequential guarantees, such as what survives a refusal, with tests.

## Explain what a reasonable edit might break

At the [NV area update](../../tpmsim/nv.go), the assignments are easy to read. Their effect on identity is easy to miss.

```go
// WRITTEN is part of the public area, so the first write changes the index Name.
```

At [Clear](../../tpmsim/clear.go), the reason for preparing several replacements together matters more than a list of the steps.

```go
// Draw all replacements before changing the hierarchy.
// A failed draw must leave the old seed and proofs together.
```

Prefer a clearer name when it carries the same meaning. Keep a readable operation together even if one short comment is useful.

## Separate specification rules from observations

Keep the command name and Part 3 clause on each handler, aligned with the [registry](../../tpmsim/registry.go) and [command directory](../tcg/commands.md). This can be the entire comment.

```go
// cmdNVWrite implements TPM2_NV_Write (Part 3 §31.7).
```

Use precise TCG terms. Cite the pinned part, clause, table or equation when it helps a reader verify a decision. If the text is ambiguous, identify the local choice and link the [conformance notes](../conformance/README.md#command-audit-across-transitions) for the reasoning.

Tests can explain an unusual fixture or the regression a case guards against. Record version-specific observations about Microsoft, swtpm or go-tpm in the test evidence or conformance notes. Keep the compatibility intent beside the code when it explains a surprising branch.

These examples illustrate judgment. They are optional wording, with no required template or comment count.

[State ownership](ownership.md) · [TCG working guide](../tcg/working-guide.md) · [Architecture and baseline](README.md#tcg)
