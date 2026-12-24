# Releases

Each version is published on [GitHub](https://github.com/yumaitau/gantry/releases) and as a container image for Intel/AMD and ARM Linux.

```bash
docker pull ghcr.io/yumaitau/gantry:0.1.0
```

| File | What it is |
| :--- | :--- |
| `gantry-<version>-linux-<arch>.tar.gz` | The program, the text recognition models, and the licences. Needs glibc 2.36 or later, as in Debian 12, Ubuntu 24.04, or RHEL 10. |
| `gantry-<version>.cdx.json` | The Debian and Rust packages in the image, in CycloneDX format. The console's JavaScript packages are in `frontend/package-lock.json`. |
| `SHA256SUMS` and `SHA256SUMS.sigstore.json` | Checksums and their signature |

The image has the text recognition models built in and turned on. For the archive, set `GANTRY_OCR_MODELS` to its `models/ocr` folder.

## Check what you downloaded

Releases are signed by the workflow that builds them, using [Sigstore](https://www.sigstore.dev), so there is no key to look after. The signature proves that a file came from the release workflow in this repository, at the tag you name. You need [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later.

```bash
VERSION=0.1.0
SIGNER="https://github.com/yumaitau/gantry/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"

# The image
cosign verify --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/yumaitau/gantry:$VERSION"

# The files
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

`gh attestation verify <file> --repo yumaitau/gantry` shows which commit and workflow run a file was built from.

Do this before you move files to a network without internet access, because Cosign needs to fetch Sigstore's current keys.

## Publish a version (maintainers)

1. Set `version` in `Cargo.toml` and `frontend/package.json`, and move the notes in `CHANGELOG.md` under a heading for it.
2. Merge to `main` and wait for CI to pass. The release stops if it has not.
3. Push a tag: `git tag -a v0.1.0 -m "Gantry 0.1.0" && git push origin v0.1.0`. Add a suffix, such as `v0.1.0-rc.1`, for a pre-release, which does not become `latest`.
