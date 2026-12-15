# Verifying a Headgate release

Each release on the [releases page](https://github.com/sovereigninfralab/headgate/releases) carries:

| File | What it is |
|---|---|
| `headgate_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows) | The `headgate` binary with `LICENSE`, `README.md` and `CHANGELOG.md` |
| `headgate_<version>_<os>_<arch>.cdx.json` | A CycloneDX software bill of materials (SBOM) for that platform |
| `SHA256SUMS` | SHA-256 checksums of every archive and SBOM |
| `SHA256SUMS.sigstore.json` | A Sigstore bundle: a keyless signature of `SHA256SUMS` made by the release workflow |

The release workflow, [`.github/workflows/release.yml`](../.github/workflows/release.yml), builds these files from the tagged commit on a GitHub-hosted runner. It records three kinds of evidence:

- a **build-provenance attestation** for every archive, SBOM and binary, saying which repository, workflow and commit produced it;
- an **SBOM attestation** linking each archive to its SBOM;
- the **signature** of `SHA256SUMS`.

All three are signed with short-lived Sigstore certificates issued to the workflow, so there is no long-lived signing key.

Check a download with any one of the methods below before running it. The examples use version `0.1.0` and Linux on x86-64; change the version and file names to match yours.

## 1. Checksums

This confirms the file matches the published list, but not who published it. Methods 2 and 3 do that.

```sh
sha256sum --check --ignore-missing SHA256SUMS      # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS  # macOS
```

## 2. GitHub artifact attestations (GitHub CLI)

Requires the [GitHub CLI](https://cli.github.com/) and a signed-in `gh`.

```sh
gh attestation verify headgate_0.1.0_linux_amd64.tar.gz \
  --repo sovereigninfralab/headgate \
  --signer-workflow sovereigninfralab/headgate/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

A successful check means the file was built by Headgate's release workflow from the `v0.1.0` tag. To check the SBOM attestation as well, add `--predicate-type https://cyclonedx.org/bom`.

## 3. Sigstore signature (cosign)

Requires [cosign](https://github.com/sigstore/cosign) version 3 or later.

```sh
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/sovereigninfralab/headgate/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then check your download against `SHA256SUMS` as in method 1. The certificate identity names the workflow file and the tag it ran for. The issuer is GitHub Actions.

## Reproducing a build

Builds are reproducible: the same commit and the same Go release give byte-identical binaries and archives. The Go release is set by the `go` line in `go.mod`. To rebuild a release from a clone of the tagged commit:

```sh
git checkout v0.1.0
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) go run ./tools/release -version v0.1.0 -out dist
cat dist/binaries.sha256
```

Compare the archive checksums with `SHA256SUMS`. You can also compare the binary checksums with the "Binaries" list in the release workflow run's summary.

## Status and sources

These commands will be run against the first real release, v0.1.0. The result will be recorded in that release's pull request; until then they have not been tested on a published release.

Sources, checked on 2026-12-14:

- `gh attestation verify` flags (`--repo`, `--signer-workflow`, `--source-ref`, `--predicate-type`): GitHub CLI 2.106.0 (2026-11-25), `gh attestation verify --help`; manual at https://cli.github.com/manual/gh_attestation_verify.
- SBOM attestation predicate type `https://cyclonedx.org/bom`: `src/sbom.ts` in [actions/attest v4.2.2](https://github.com/actions/attest/tree/v4.2.2), which `actions/attest-sbom` v4.1.0 uses.
- `cosign sign-blob --bundle` and `cosign verify-blob --bundle --certificate-identity --certificate-oidc-issuer`: [cosign v3.1.5 command reference](https://github.com/sigstore/cosign/tree/v3.1.5/doc). The release workflow installs cosign v3.1.5 through `sigstore/cosign-installer` v4.1.4.
