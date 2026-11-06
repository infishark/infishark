#!/usr/bin/env sh
# InfiShark CLI installer for Linux and macOS.
# curl -fsSL https://cdn.infishark.com/install.sh | sh
set -eu
REPO=infishark/infishark
CDN=https://cdn.infishark.com
BIN=infishark
DEST="${INFISHARK_BIN_DIR:-$HOME/.local/bin}"
OUT="$DEST/$BIN"
say() { printf '==> %s\n' "$1"; }
warn() { printf 'note: %s\n' "$1" >&2; }
die() { printf 'error: %s\n' "$1" >&2; exit 1; }
download() { curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 15 --max-time 180 --max-filesize "$3" "$1" -o "$2"; }
hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
    else die "SHA-256 verification requires sha256sum or shasum."; fi
}

sys_dir() {
    if [ "$os" = "Darwin" ]; then
        # /usr/bin is SIP-protected on macOS.
        printf '%s' /usr/local/bin
    else
        printf '%s' /usr/bin
    fi
}

system_link() {
    sysdir="$(sys_dir)"
    sysout="$sysdir/$BIN"
    case "$DEST" in
        "$sysdir"|/usr/bin|/usr/local/bin|/bin) return ;;
    esac
    if [ -L "$sysout" ]; then
        existing="$(readlink "$sysout" 2>/dev/null || true)"
        if [ "$existing" = "$OUT" ]; then
            say "System link already present: $sysout -> $OUT"
            return
        fi
    fi
    case "${INFISHARK_SYSTEM_LINK:-}" in
        0|false|no|N|n) return ;;
        1|true|yes|Y|y) ;;
        *)
            say "Recommended: link $BIN into $sysdir so sudo $BIN works (sudo ignores ~/.local/bin)."
            ans=
            if [ -e /dev/tty ] && printf 'Create %s -> %s? [Y/n] ' "$sysout" "$OUT" >/dev/tty 2>/dev/null; then
                IFS= read -r ans </dev/tty || ans=
            else
                warn "No TTY; skipping system link. Re-run with INFISHARK_SYSTEM_LINK=1 or: sudo ln -sfn \"$OUT\" \"$sysout\""
                return
            fi
            case "$ans" in
                ''|Y|y|yes|YES|Yes) ;;
                *)
                    warn "Skipped. You can add it later with: sudo ln -sfn \"$OUT\" \"$sysout\""
                    return
                    ;;
            esac
            ;;
    esac
    if [ -e "$sysout" ] && [ ! -L "$sysout" ]; then
        warn "$sysout already exists and is not a symlink; not overwriting"
        return
    fi
    say "Linking $sysout -> $OUT"
    if [ "$(id -u)" -eq 0 ]; then
        mkdir -p "$sysdir"
        ln -sfn "$OUT" "$sysout"
    else
        command -v sudo >/dev/null 2>&1 || {
            warn "sudo not found; create the link yourself: ln -sfn \"$OUT\" \"$sysout\""
            return
        }
        sudo mkdir -p "$sysdir"
        sudo ln -sfn "$OUT" "$sysout"
    fi
    say "Linked $sysout -> $OUT"
}


os="$(uname -s)"
arch="$(uname -m)"
case "$os-$arch" in
    Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
    Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-gnu ;;
    Darwin-x86_64) target=x86_64-apple-darwin ;;
    Darwin-arm64) target=aarch64-apple-darwin ;;
    *) die "No prebuilt CLI for $os-$arch. See https://docs.infishark.com/docs/sdk/install" ;;
esac
command -v curl >/dev/null 2>&1 || die "Install curl, then rerun the installer."
command -v tar >/dev/null 2>&1 || die "Install tar, then rerun the installer."
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die "SHA-256 verification requires sha256sum or shasum."
fi
tmp="$(mktemp -d)"
staged=
trap 'rm -rf "$tmp"; if [ -n "$staged" ]; then rm -f "$staged"; fi' EXIT HUP INT TERM
name="$BIN-$target.tar.gz"
if download "$CDN/cli/latest.txt" "$tmp/latest.txt" 16384; then
    # A strict manifest pins one complete release before any archive is fetched.
    if ! awk -v target="$target" '
        NR==1 {if ($0!="infishark-cli-release 1") exit 1; next}
        NR==2 {if (NF!=2 || $1!="version" || $2!~/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) exit 1; version=$2; next}
        NR==3 {if (NF!=2 || $1!="revision" || $2!~/^[1-9][0-9]*$/ || $2>4294967295) exit 1; revision=$2; next}
        {if (NF!=4 || $1!="asset" || $2!~/^(x86_64|aarch64)-(unknown-linux-gnu|apple-darwin)$|^x86_64-pc-windows-msvc$/ || seen[$2]++ || length($3)!=64 || $3~/[^0-9a-f]/ || $4!~/^[1-9][0-9]*$/ || $4>268435456) exit 1;
         if ($2==target) {digest=$3; size=$4}; count++}
        END {if (NR!=8 || count!=5 || digest=="" || version=="" || revision=="") exit 1; print version, revision, digest, size}
    ' "$tmp/latest.txt" > "$tmp/selected.txt"; then die "Invalid R2 release manifest; installation stopped."; fi
    read -r version revision digest size < "$tmp/selected.txt"
    url="$CDN/cli/releases/v$version/r$revision/$name"
    say "Installing InfiShark v$version from R2 (distribution revision $revision, $target)"
    download "$url" "$tmp/pkg.tar.gz" "$size" || die "R2 archive unavailable. Try again later."
else
    warn "R2 release lookup unavailable; using GitHub. This release uses the updater published on GitHub."
    release_url="$(curl --proto '=https' --proto-redir '=https' -fsSLI --connect-timeout 15 --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" || die "Neither R2 nor GitHub release lookup succeeded."
    case "$release_url" in "https://github.com/$REPO/releases/tag/"*) ;; *) die "Unexpected GitHub release URL." ;; esac
    tag="${release_url##*/}"
    version="${tag#v}"
    printf '%s\n' "$version" | awk '/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ {ok=1} END {exit !ok}' || die "Invalid GitHub release tag."
    [ "$tag" = "v$version" ] || die "Invalid GitHub release tag."
    base="https://github.com/$REPO/releases/download/$tag"
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS" 65536 || die "GitHub checksums unavailable."
    digest="$(awk -v name="$name" '$2==name || $2=="*"name {if (length($1)!=64 || $1~/[^0-9a-f]/) exit 1; hash=$1; count++} END {if (count!=1) exit 1; print hash}' "$tmp/SHA256SUMS")" || die "Missing or invalid GitHub checksum."
    say "Installing InfiShark $tag from GitHub ($target)"
    download "$base/$name" "$tmp/pkg.tar.gz" 268435456 || die "GitHub archive unavailable."
    size="$(wc -c < "$tmp/pkg.tar.gz" | tr -d ' ')"
fi
actual_size="$(wc -c < "$tmp/pkg.tar.gz" | tr -d ' ')"
[ "$actual_size" = "$size" ] || die "Archive size does not match; installation stopped."
[ "$(hash_file "$tmp/pkg.tar.gz")" = "$digest" ] || die "Archive checksum does not match; installation stopped."
# Extract only the expected executable into a new file, without archive paths or links.
tar -xOzf "$tmp/pkg.tar.gz" "$BIN" > "$tmp/$BIN" || die "Archive has no CLI executable."
[ -s "$tmp/$BIN" ] || die "CLI executable is empty."
mkdir -p "$DEST"
staged="$(mktemp "$DEST/.infishark-install.XXXXXX")"
cat "$tmp/$BIN" > "$staged"
chmod 0755 "$staged"
mv -f "$staged" "$OUT"
staged=
say "Installed InfiShark to $OUT"
case ":$PATH:" in *":$DEST:"*) ;; *) warn "Add the CLI to PATH: export PATH=\"$DEST:\$PATH\"" ;; esac
system_link
say "Done. Run: $BIN ports"
