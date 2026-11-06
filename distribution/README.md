# CLI distribution

The CLI version is 0.3.2 and its distribution revision is 1. This build uses the original v0.3.2 source commit `8e65754e8fab4b06a45ac4f6b2b4d86f25d05d60` with changes to CLI installation and updating. The original release tag and archives stay at their original hashes.

The CDN installers use `https://cdn.infishark.com/cli/latest.txt` to select a complete R2 release. If that lookup is unavailable, they can install the latest GitHub release after checking its `SHA256SUMS`. A malformed manifest or failed archive checksum stops installation. GitHub fallback installs the updater included in the GitHub release. Unsupported platforms need a manual source build; the installer no longer installs system packages or starts a Cargo build automatically.

`infishark update` prefers a newer GitHub release, then checks R2 if GitHub is unavailable or has no newer version. R2 can also supply a higher distribution revision of the same CLI version. An equal revision is already up to date, and a lower version never replaces a higher version. `infishark update --check` reports the available version without replacing the executable. Downloads require HTTPS and matching size and SHA-256 checksums before extraction. Checksums detect damaged or mismatched downloads; their trust comes from HTTPS and control of the release accounts.

The original GitHub v0.3.2 executable has no R2 update path. Its users must rerun the CDN installer once, or install a future GitHub release containing this updater.

## Release manifest

`latest.txt` is ASCII, with one line for each item and a final newline. The five targets are required, and each target occurs once. The version is a stable `major.minor.patch` value and the revision is a positive 32-bit integer. An archive can be at most 256 MiB.

```text
infishark-cli-release 1
version 0.3.2
revision 1
asset x86_64-unknown-linux-gnu <sha256> <bytes>
asset aarch64-unknown-linux-gnu <sha256> <bytes>
asset x86_64-apple-darwin <sha256> <bytes>
asset aarch64-apple-darwin <sha256> <bytes>
asset x86_64-pc-windows-msvc <sha256> <bytes>
```

Archives use `cli/releases/v<VERSION>/r<REVISION>/infishark-<TARGET>.tar.gz`, or `.zip` for Windows. Each contains a root-level `infishark` or `infishark.exe`. The same release directory contains the source archive, `SHA256SUMS`, and `release-provenance.json` with source and build details. Release directories are immutable. A distribution revision identifies a distinct set of binaries while preserving the CLI version shown by `--version`.

Upload and verify all five archives, source, checksums, and provenance before publishing `latest.txt`. Publish the installers after the manifest is readable through the CDN. Back up the previous manifest and installer objects, preserving their metadata. The latest manifest and installer objects use `Cache-Control: no-store`; versioned objects use immutable caching.

When publishing a new version, update the CLI workspace version and reset `DISTRIBUTION_REVISION` to 1. For another build of the same version, increment `DISTRIBUTION_REVISION` and publish a new release directory. Publish the same updater on GitHub when access returns so both distribution paths remain available to its users.
