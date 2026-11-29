# Maintainer release security review — scope and residual risks

This is an internal design/implementation review checklist based on the current repository and prior milestone documentation, not an independent code audit, penetration test or certification. It records boundaries and unresolved questions for external review. Prior CI success establishes regression evidence only.

| Boundary | Implemented controls | Residual risk / required review |
| --- | --- | --- |
| Untrusted artifact intake | Descriptor-relative regular-file inventory, identity checks, bounded parser, no unsafe deserialization | Native parser flaws, local races and resource exhaustion; independent OS isolation and adversarial parser review |
| Numerical evidence | Explicit supported layout/dtype, bounded metrics, coverage and abstention | False negatives, false positives, numeric instability, model-family shift; independent real labeled evaluation |
| Optional runtime | Fixed synthetic tasks, isolated container restrictions, vetted local image pin, no unisolated fallback | Kernel/container escape, dependency and mutable base-image risks; actual model smoke and full image audit |
| Causal experiments | Explicit operator approval, fixed synthetic controls, temporary hooks | Limited statistical controls and generalization, no validated causal attribution or repair |
| Guardian | Independent typed exact mock policy, deny precedence, token binding, atomic replay ledger | Same-process bypass, real executor isolation/authentication and distributed state absent; not a production gateway |
| Signed trust | Separate roles, exact digest binding, expiry, epoch and sequence checks, logical quarantine | Key custody, stale unseen revocation, entire-ledger rollback, check-to-use races, unverified publisher assertions |
| SOC and graph | Explicit redacted local projection, fixed vocabularies, deterministic IDs | Trusted-producer fabrication, digest correlation/privacy, native CEMS/ARTEX staging and identity gaps |
| Benchmark | Pinned protocol, declared group split checks, abstention-aware metrics | Ground-truth and group assertions not independently verified; synthetic results cannot establish real efficacy |
| Dashboard | Loopback, operator token, strict Host/Origin, CSP, escaped HTML and read-only connections | Local host compromise, token theft, browser extensions, DoS, no TLS or multi-tenant authorization; independent testing required |
| Packaging | Pinned direct dependencies, archive checks, runtime inventory and audit gate | Transitive hash locking, native/OS/image SBOM, signed release, independent reproducibility and disclosure/rights pending |

External review should prioritize untrusted parser and native library boundaries, actual process/container isolation, concurrency/rollback, secret custody, malformed protocol inputs, and fail-closed behavior. Validate evidence against exact commit and environment. Review all workflow permissions and action pins before publishing. No model payloads, credentials or exploit-enabling details should be placed in public issue or CI artifacts.

## Explicit exclusions

No independent reviewer was engaged in this PR. No real malicious checkpoint was obtained or executed. No production tool broker was deployed. No live SOC evidence was sent. No dependency advisory result is claimed before the workflow runs. No license or reporting channel was chosen on the owner's behalf. No release was signed, tagged or published.

Any finding discovered during independent review must be tracked, remediated or explicitly accepted within an appropriately narrow scope before release. See [SECURITY](../SECURITY.md) for private disclosure instructions and [release gates](release.md) for the acceptance record.
