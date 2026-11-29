# v0.15.0 research-preview release candidate

Status: unpublished, pending gate evidence and explicit owner approval. This completes the original development roadmap at research-preview scope, not the scientific or production readiness gates. The master build guide remains the design authority; implemented scope is documented in [capabilities](capabilities.md), [security review](release-security-review.md), and the individual engine documents.

## Gate checklist

| Gate | Evidence required | Status at PR creation |
| --- | --- | --- |
| Previous baseline | PR #14 CPU 3.11/3.12, fixture isolation, post-merge CI | Passed: runs 46210384813 and 46210542953 |
| Candidate regression | Exact candidate commit, all foundation-ci jobs, coverage report | Pending |
| Package reproducibility | Two independently staged wheels with identical SHA-256 under same pinned build-tool versions/source epoch; source archive and source-derived wheel content checks | Pending |
| Clean install | Wheel and source-derived wheel; all six console entry points; schema/docs presence; pip check | Pending |
| Python inventory and known vulnerabilities | Actual runtime environment CycloneDX component SBOM; exact resolved versions; complete advisory audit with zero known findings | Pending |
| Synthetic evidence | Actual Tier 0 held-out report, manifest and protocol pins, expected fixture checks | Pending |
| Optional sandbox | Separate model-smoke workflow; reviewed local image digest and full dependency/native/OS audit | Pending, optional functionality not cleared for hostile production use |
| ARTEX contract | Separate artex-contract workflow and staging review | Pending |
| Independent review | External code/security review and recorded remediation or explicit residual risk | Pending; no independent review claimed |
| License and rights | Owner confirms original software license; third-party dependency and asset terms reviewed | Pending; no license assumed |
| Disclosure | Owner confirms private reporting channel and responsible disclosure process | Pending |
| Branding | Owner-approved valid griffin asset, repository-relative reference checked | Pending; invalid two-byte banner omitted from packages |
| Signature/publication | Independently vetted signing key/tool, verification procedure, owner authorizes tag and publication | Pending; no automatic signing or publication |

A failed or absent result is not a pass. These are research-preview candidate gates; production additionally requires independently authorized real datasets, preregistered detection/coverage targets, classifier calibration, independently tested isolation, non-bypassable real tool brokers, authenticated approval and deployment enforcement. A release gate cannot confer model trust.

## Build and inspect

From a trusted Linux checkout at the exact reviewed commit:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
ruff check .
mypy src
pytest -q --cov=gerasene_demoniac --cov-report=term-missing
python -m build
python -m venv /tmp/gd-release-check
/tmp/gd-release-check/bin/python -m pip install --only-binary=:all: dist/*.whl
/tmp/gd-release-check/bin/python -m pip check
/tmp/gd-release-check/bin/gerasene-demoniac --version
```

Network is required only for provisioning dependencies and external advisory lookup; static and synthetic tests require no model downloads. Use an offline trusted wheelhouse when available. The wheel installs schemas and documentation under share/gerasene-demoniac in the installation prefix. Source archive contains tests, scripts, benchmark generator, docs, schemas and sandbox sources; no checkpoint files or invalid banner. The optional sandbox is built from a vetted source checkout, not from a wheel alone.

Run Actions > release-candidate > Run workflow on the reviewed branch after merge. It runs on Python 3.11 and 3.12 with read-only repository permissions and immutable action references. It performs full CPU regression (optional Docker/model tests remain separate), independent archive staging, wheel hash comparison, source archive content validation, rebuild from source archive, and clean installations. It emits package verification, source commit and epoch, SHA256SUMS, build environment, pytest/coverage evidence, runtime inventory, advisory report, and actual synthetic held-out report with dataset and protocol. It does not upload to PyPI, create tags, create a GitHub release, sign, or access model artifacts. GitHub Actions run artifacts are retained for 14 days; they are candidate evidence, not a published release.

Wheel reproducibility is same runner/toolchain, not independent cross-machine verification. Source archive and its derived wheel are checked for required content; source archive byte reproducibility is not asserted. Build backend versions are pinned; resolved tooling and runtime versions are recorded but not hash-locked. A full transitive hash lock and independently verified wheelhouse remain outstanding. A checksum detects changes relative to an independently trusted digest, not publisher authenticity.

## Dependency inventory and audit

The runtime inventory script runs inside a fresh wheel environment, recording installed distributions (including pip/venv tooling if present), a CycloneDX 1.5 component inventory with first-party metadata, and an exact-version requirements snapshot excluding the first-party project. This is a Python component SBOM, not a dependency-edge graph, native library inventory or optional model image SBOM. The pinned pip-audit tool runs in a separate environment and checks the recorded dependency versions against advisory data. No automatic upgrades or ignore list. The audit completeness checker refuses missing, skipped, unexpected or vulnerable entries. A network/service failure fails the job; output already created is retained. Audit results are time-bound and cannot establish absence of vulnerabilities. The project itself is not queried as a published PyPI package.

For optional inference, separately record the exact image ID, base image digest, OS packages and all Python/native dependencies; independently review Torch/Transformers and their transitive closure. Do not interpret the core runtime SBOM as an image audit. The optional image base tag and transitive dependencies remain unlocked. Review all licenses/notice obligations before distribution.

## Independent review and publication

Provide a reviewer the exact source commit, package hashes, test outputs, inventory, advisory results and limitations, not secret material or dangerous model fixtures. Record reviewer identity/authorization privately as appropriate, scope, findings, remediation and retest. Obtain approval of license and private disclosure route, verify asset rights, and document residual risks. Only the owner may approve release publication. A separate authorized signing/publication procedure must bind exact artifact hashes to verified signer identity and record verification instructions. No signing key or publication credentials are requested or included here. Do not create a tag or release from an unreviewed candidate.

## Candidate audit remediation (2026-11-29)

Run [46242449756](https://github.com/breakingcircuits1337/gerasene-demoniac/actions/runs/46242449756) on commit 88a7f2b passed regression, reproducible wheels, clean installs and synthetic benchmark gates on both Python versions, but failed dependency audits: pip 24.0 (3.11) and 25.0.1 (3.12) had six advisories each; setuptools 79.0.1 (3.11) had two. Audit reports list fixes through pip 26.2 and setuptools 84.1.0. Core runtime packages had no reported advisories in that run. Both jobs measured 256 tests passed, four skipped, 86% overall coverage; synthetic holdout 2 TP, 4 TN, 2 abstained negatives. These are historical results, not a current candidate pass or real-backdoor efficacy.

The follow-up pins pip 26.3 and setuptools 84.2.1 in host provisioning and clean runtime, source-derived runtime and auditor virtual environments, updates the setuptools build pin, compares both clean installed dependency inventories, and retains complete audit enforcement with structured finding output. Node 24 action versions are pinned to immutable upstream commits (checkout v7.0.1, setup-python v7.1.0, upload-artifact v7.0.2, setup-go v7.1.0). Release-candidate also runs on packaging/tooling pull request changes; manual main validation remains required. No advisory is ignored. A fresh passing audit is required; optional inference image and full build/tooling transitive audit remain separate, as do all other release gates.
