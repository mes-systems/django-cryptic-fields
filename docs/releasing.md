# Publishing and verifying a release

Publication is disabled by default. A tag or merge does not publish. The manual
`Publish reviewed release` workflow defaults to `validation`, which builds and
tests without OIDC or upload. Publishing requires selecting `testpypi` or
`pypi`, explicit intent, and that registry's separate enable flag. Production
publishes the same attested distributions to PyPI and as an immutable GitHub
Release; TestPyPI never creates a GitHub Release.

## Maintainer setup

1. Require reviews and the existing CI checks on the default branch, including
   release-pipeline validation. Protect changes to workflows, release scripts and
   their composite action under the same review process.
2. Restrict creation of `v*` tags to authorized release maintainers and prevent
   their modification or deletion. A release tag identifies the reviewed commit
   on `main`, not a mutable pointer.
3. Configure the following independent GitHub environments and registries:

   | Target | Build environment | Publisher environment | Repository enable variable |
   | --- | --- | --- | --- |
   | TestPyPI | `testpypi-build` | `testpypi` | `DCF_TEST_RELEASE_ENABLED` |
   | PyPI | `release-build` | `pypi` | `DCF_RELEASE_ENABLED` |

   On each require at least one reviewer, disable administrative bypass, and
   allow exactly one deployment tag policy, `v*`; do not allow branch deployment
   or implicit environment creation. For both production environments, prevent
   self-review. For the two TestPyPI environments only, an owner may allow a
   single maintainer to approve their own dispatch; manual reviewer approval is
   still required. The preflight requires an explicit self-review policy and
   checks existing environments, reviewer requirements, administrative bypass
   and tag policies via GitHub's API. Branch protection and immutable tag rules
   remain owner-managed.
4. Configure [Trusted Publishing](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)
   **separately** on the approved registry's `django-cryptic-fields` project:
   owner `mes-systems`, repository `django-cryptic-fields`, workflow
   `release.yml` and that registry's publisher environment from the table.
   Neither build environment may be a registry Trusted Publisher. Do not configure
   a test identity on production PyPI, or store registry API tokens in GitHub.
5. After separately authorizing and configuring the TestPyPI qualification,
   set `DCF_TEST_RELEASE_ENABLED=true` and run the procedure below with target
   `testpypi`. This uploads only to `https://test.pypi.org/legacy/` and checks
   TestPyPI's returned bytes and proofs; it does not promote or publish anything
   on production PyPI or GitHub Releases. Confirm the real protected environment claims are present
   on GitHub Sigstore certificates and both predicate types are accepted by the
   registry. The local validation workflow cannot establish this.
6. For production, enable [immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
   in the repository settings. The workflow must obtain a successful live
   `enabled: true` response from GitHub's immutable-release setting API before
   it creates a draft or uploads to PyPI, and again before publication.
   The [setting endpoint](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository)
   requires repository Administration **read** access. Anonymous access is
   unavailable and the ordinary workflow token may not have this permission.
   If necessary, independently authorize a short-lived, repository-scoped
   credential with **Administration: read only** (fine-grained token or
   narrowly scoped GitHub App token), placed in the protected `pypi`
   environment as `DCF_RELEASE_SETTINGS_READ_TOKEN`. It is used only for the
   fixed HTTPS GET of that setting, never for uploads, publishing, or changing
   configuration; otherwise the workflow attempts the read with its existing
   token. Denied, unavailable or disabled settings stop production publication.
   Do not grant a broad personal token or Administration write access.
7. Only after successful live TestPyPI qualification, separate approval and
   the production setup above, set `DCF_RELEASE_ENABLED=true`. Keep it unset
   or false otherwise. The workflow does not provision this credential or
   alter repository settings.

GitHub environment protection and Trusted Publishing are security boundaries.
Workflow guards alone cannot protect against someone able to change and run a
workflow from an untrusted ref. The repository does not configure these
external settings or assert that they are already enabled.

## Release procedure

1. Update the version in `pyproject.toml` in a reviewed change. Development and
   local versions are rejected for registry publication.
2. Wait for successful **push** workflows on the exact commit on `main`:
   Foundation checks, Installed wheel type contract, PostgreSQL, Vault
   compatibility, Vault integration and Release pipeline validation.
3. Create the immutable `v<version>` tag on that exact commit. Run the workflow
   at that tag, select the authorized registry target and explicitly select
   `publish`. Review the SHA and protected environment approval requests,
   including the separate production publishing job; do not approve an unreviewed workflow, a different version or another target.
4. Inspect the final registry verification and, for production, the native
   GitHub release and asset verification. Both must pass for production success.
   A failed PyPI upload or Integrity check leaves the GitHub release a draft.
   If PyPI succeeded but a subsequent GitHub step failed, the draft or published
   release requires explicit operator reconciliation. Do not automatically
   retry, overwrite or delete releases/assets, skip existing uploads or move
   tags. Registry publication and GitHub release publication are not an atomic
   transaction; do not edit the staged draft, release settings, tag or
   protection rules while the workflow runs. The last draft/settings check
   and GitHub's publication API are not an atomic compare-and-set; final
   verification detects a mismatch rather than guaranteeing a rollback.

## What the pipeline verifies

- `uv build` creates one pure-Python wheel and one source distribution. A
  manifest binds exact filenames, SHA-256, byte sizes, version, source revision,
  release target, workflow run and attempt. Unexpected files, changed bytes,
  duplicate manifest keys and inconsistent package metadata fail the gate.
- The build job requests genuine GitHub Actions
  [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance), one subject
  per distribution. The official `pypi-attestations` converter preserves the
  signed statement and signature in its [PEP 740](https://peps.python.org/pep-0740/)
  representation. Verification checks the exact distribution, signed source
  revision, workflow, run, hosted runner and target-specific build environment.
- Separate unprivileged jobs install the exact wheel downloaded by immutable
  artifact ID. They run the full supported Python/Django matrix, optional
  providers, public types, real PostgreSQL, real Vault, strict hybrid TLS,
  Celery and Django Tasks recovery checks. Source distribution installation uses
  a throwaway build for validation; the release wheel is never rebuilt or
  replaced. Installed runtime dependencies in the package qualification lane
  are audited. Ordinary PR and main CI keep the existing service matrices.
- After every test passes and the selected publisher environment is approved,
  the preparation job verifies the original build evidence and requests a distinct
  [PyPI Publish attestation](https://docs.pypi.org/attestations/publish/v1/) per
  unchanged file. Exactly one SLSA and one Publish attestation are required.
  Both must identify the approved workflow, tag, commit and run attempt, and
  their distinct target-specific build and publisher environments must match.
  The production job downloads the prepared distributions and proofs by
  immutable artifact ID; it never rebuilds or resigns them.
- Production uses a separately approved publishing job with GitHub release write
  permission. It requires the existing reviewed tag, immutable releases enabled,
  and absence of any existing GitHub draft or release for that tag. It creates a
  draft and attaches exactly 11 files: the wheel, sdist, manifest, and the original
  SLSA/Publish Sigstore bundles and PEP 740 sidecars for each distribution.
  It verifies the draft's identity and every uploaded name, SHA-256 and size.
  Nothing is attached, replaced or deleted on existing releases.
- Immediately before uploading to PyPI or TestPyPI, the publisher repeats the
  live source gates: current remote tag, current `main` ancestry, latest exact
  source CI results and protection checks. Production additionally rechecks the
  staged draft and immutable setting. The pinned **uv 0.14.0** uploads the exact
  existing sidecar files via short-lived OIDC authentication:
  `uv publish --trusted-publishing always --attestations never`. Here `never`
  means never **generate** new attestations, not discard existing ones.
- The workflow downloads the actual distributions from the selected registry,
  compares size and SHA-256 with the manifest, and verifies both original
  predicates from its [Integrity API](https://docs.pypi.org/api/integrity/).
  Only after successful production PyPI verification and another source/draft/
  immutable-setting check does it publish the exact GitHub draft by release ID.
  It requires the published release's immutable state, matching assets, and
  successful `gh release verify` and `gh release verify-asset` for all 11 assets.
  The production job installs the checksum-pinned official GitHub CLI 2.108.0
  with SHA-256 Git reference support (see [GitHub CLI #13429](https://github.com/cli/cli/issues/13429)).
  Its exact version and both native verification command usages must be present
  before any write; an old runner CLI returning generic help cannot pass.
  GitHub natively generates its own immutable-release attestation, distinct
  from the PyPI Publish assertion covering PyPI files.
- The manifest, original Sigstore bundles, PEP 740 attestations, registry proofs
  and GitHub verification evidence are retained as workflow artifacts. Build,
  compatibility, validation, TestPyPI and proof preparation have no GitHub
  release write permission.

No publication job runs on a pull request. The pipeline currently permits only
one pure-Python wheel and one sdist; future native or platform-specific wheels
must extend the manifest, qualification and per-file proof collection together.

## Consumer verification

Verify the exact distribution before installing it. Compare its SHA-256 against
the successful **production** release's retained manifest, then use the official
PEP 740 verifier against the expected repository. For example, for an already
downloaded production wheel:

```sh
wheel="django_cryptic_fields-<version>-py3-none-any.whl"  # substitute the exact filename
sha256sum "$wheel"
uvx --from pypi-attestations==0.0.32 pypi-attestations verify pypi \
  --repository https://github.com/mes-systems/django-cryptic-fields "$wheel"
```

Check the exact file's PyPI Integrity API response at
`https://pypi.org/integrity/django-cryptic-fields/<version>/<filename>/provenance`.
Require the two expected predicates, the `release.yml` workflow/`pypi` publisher,
and the reviewed source commit in the SLSA statement. The repository CLI check
alone does not enforce this project's complete release policy. Never substitute
TestPyPI proof, an unrelated package/version or a different artifact hash.
Retain approved dependency locks/hashes when installing.

When downloading the production package from its GitHub Release, also verify
the native immutable release and exact downloaded file (including the manifest
and sidecars when using them). For example:

```sh
tag="v<version>"  # substitute the exact tag
gh release verify "$tag" --repo mes-systems/django-cryptic-fields
gh release verify-asset "$tag" "$wheel" --repo mes-systems/django-cryptic-fields
```

GitHub's automatically generated source-code archives are not those uploaded
package distributions and are not covered by the per-asset verification.

Attestations establish artifact origin and integrity, not absence of defects,
vulnerabilities, reproducible builds, regulatory compliance, or correct deployment
configuration. A missing or mismatched proof is unresolved, not evidence that
the package is safe. See the [PyPI attestation security model](https://docs.pypi.org/attestations/security-model/).

## Local validation

With Python 3.13 and uv **0.14.0**, run:

```sh
uv venv --python 3.13 .venv-release
uv pip install --python .venv-release/bin/python --require-hashes \
  -r scripts/release/verify-requirements.txt
.venv-release/bin/python -m unittest discover -s scripts/release/tests -v
```

These tests reject untrusted or mismatched identities and malformed evidence.
They do not request OIDC credentials or publish. Live release qualification
requires separate authorization and configured protected environments.
