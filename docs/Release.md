# Release guide

`VERSION` supplies the release version. `config/release.json` supplies internal
bundle metadata and the repository URL. Package filenames use that version.

The release version is **0.2.2** (build **38**). See the
[changelog](../CHANGELOG.md#022) and [upgrade steps](Installation.md#update-the-app).
All six Rust crates inherit the app version from `rust/Cargo.toml`.

| Component | v0.2.1 | v0.2.2 |
| --- | --- | --- |
| Mac support revision | 55 | 57 |
| Mirra Bridge revision | 2 | 4 |
| Support package schema | 5 | 5 |
| Bridge protocol | 2 | 2 |

Bridge revision 4 build 1 ships both arm64 and arm64e Settings slices.
Mirra compares the revision first, then the build. A missing build counts as
zero so earlier installations of revision 4 can receive the corrected pane.

## Prepare

- Update the changelog and compatibility documentation for the change.
- Check the support and bridge revisions in Python and Rust. The endpoint
  compiler takes its bridge revision and build from `scripts/bridgeclient.py`.
- Run relevant source and native checks, plus device tests for runtime changes.
- Record the host's SIP configuration with live test results. Fully enabled SIP
  is currently unsupported; use disabled or compatible partially enabled SIP.
- Build from a clean checkout or the source for the selected release tag.
- Check the app signature, bundled runtime and third-party notices.
- Mount the DMG, verify the Applications shortcut and test app relocation.
- Review screenshots and exported files for private data.

## Build the DMG

```sh
make package
```

The command creates `Mirra-v<version>.dmg` under `dist/app` and prints its SHA-256.
Stage the selected DMG under `dist/v<version>/` alongside `SHA256SUMS` and
`RELEASE-NOTES.md`, following the v0.1.0 release layout. Keep internal build
numbers out of release asset names. Advance the internal bundle number for
each published build. The original v0.2.2 tag points to build 37 (support 56).
The updated DMG uses build 38 (support 57). Link the exact build commit in the
release notes so users can download the matching source.

## Release signing

Local builds use ad-hoc signing. The v0.2.2 distribution uses a new
self-signed Mirra certificate and has no Apple notarization. Signature
verification checks integrity. Apple trust and Gatekeeper approval require
separate checks. Record the signing identity and notarization status of the
final DMG in its release notes.
Keep the certificate's private key and keychain password outside the repository
and release assets.

`make package` produces an ad-hoc signed local build. For the self-signed
distribution, run `make app`, sign every bundled macOS binary with the selected
identity while preserving its identifier, entitlements and flags, then refresh
the Python and support hash manifests. Preserve the arm64 iOS endpoint: it is
signed separately on the bridge. Restore the bundled runtime's read-only
permissions, sign the outer app last, and verify all signatures, manifests and
deployment targets.

Package that existing signed app with `python3 scripts/package.py`. Running
`make package` afterward rebuilds the app with ad-hoc signing. Verify signatures
and the bundled runtime again after copying the app from the mounted DMG and
ejecting the image.

## Publish

Review the staged source, Git identity and repository remote before committing.
Keep generated builds, private profiles and runtime logs out of version control.
Tag the selected version and attach the app DMG and checksum file to the release.
GitHub automatically provides **Source code (zip)** and **Source code (tar.gz)**
downloads for that tag.

Build and packaging commands create local files; publication is a separate step.
Release notes should identify Mirra as experimental and describe the change,
tested configurations, compatibility limits and signing status. Use the DMG to
install the app and GitHub's source downloads to build it.

See [Publishing](Publishing.md), [Distribution](Distribution.md) and
[Screenshots](Screenshots.md).
