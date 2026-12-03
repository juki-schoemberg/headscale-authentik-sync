#!/usr/bin/env bash
# Installiert oder aktualisiert hs-authentik-sync aus einem GitHub-Release.
#
#   sudo bash install.sh vX.Y.Z
#   sudo bash install.sh vX.Y.Z --tarball ./hs-authentik-sync-vX.Y.Z.tar.gz --sums ./SHA256SUMS
#
# Bei privatem Repo: GITHUB_TOKEN (read-only, contents:read) in der Umgebung setzen,
#   sudo GITHUB_TOKEN=... bash install.sh vX.Y.Z
# oder Tarball + SHA256SUMS vorher selbst herunterladen und --tarball/--sums nutzen.
set -euo pipefail

REPO="juki-schoemberg/headscale-authentik-sync"
NAME="hs-authentik-sync"
PREFIX="/opt/${NAME}"
ETC="/etc/${NAME}"
UNIT_DIR="/etc/systemd/system"
SYNC_USER="hs-sync"
SYNC_GROUP="headscale"

die() { echo "FEHLER: $*" >&2; exit 1; }
info() { echo "==> $*"; }

usage() {
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

[[ $# -ge 1 ]] || usage
VERSION="$1"; shift
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]] || die "Version muss wie vX.Y.Z aussehen: $VERSION"

TARBALL=""
SUMS=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tarball) TARBALL="$2"; shift 2 ;;
        --sums) SUMS="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) die "Unbekannte Option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "Bitte mit sudo ausfuehren"
command -v python3 >/dev/null || die "python3 fehlt"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "Python >= 3.11 noetig"
getent group "$SYNC_GROUP" >/dev/null || die "Gruppe $SYNC_GROUP existiert nicht (Headscale installiert?)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ASSET="${NAME}-${VERSION}.tar.gz"

download() {
    local url="https://github.com/${REPO}/releases/download/${VERSION}/$1"
    local out="$2"
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
        # Private Repos: Asset ueber die API laden.
        local api="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
        local id
        id="$(curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" "$api" \
            | python3 -c 'import json,sys; n=sys.argv[1]; print(next(a["id"] for a in json.load(sys.stdin)["assets"] if a["name"]==n))' "$1")" \
            || die "Asset $1 im Release ${VERSION} nicht gefunden"
        curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/octet-stream" \
            -o "$out" "https://api.github.com/repos/${REPO}/releases/assets/${id}"
    else
        curl -fsSL -o "$out" "$url"
    fi
}

if [[ -z "$TARBALL" ]]; then
    info "Lade ${ASSET} und SHA256SUMS (${VERSION})"
    download "$ASSET" "$WORK/$ASSET"
    download "SHA256SUMS" "$WORK/SHA256SUMS"
else
    [[ -n "$SUMS" ]] || die "--tarball braucht --sums"
    cp "$TARBALL" "$WORK/$ASSET"
    cp "$SUMS" "$WORK/SHA256SUMS"
fi

info "Pruefe Checksumme"
( cd "$WORK" && grep -E "  ${ASSET//./\\.}\$" SHA256SUMS | sha256sum -c --strict - ) \
    || die "Checksumme stimmt nicht"

mkdir -p "$WORK/x"
tar -xzf "$WORK/$ASSET" -C "$WORK/x" --no-same-owner
SRC="$WORK/x/${NAME}-${VERSION}"
[[ -f "$SRC/hs_authentik_sync.py" ]] || die "Tarball unvollstaendig"

info "Benutzer ${SYNC_USER}"
if ! id "$SYNC_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
        --gid "$SYNC_GROUP" "$SYNC_USER"
fi

info "Installiere nach ${PREFIX}/${VERSION}"
DEST="${PREFIX}/${VERSION}"
install -d -m 0755 "$PREFIX"
rm -rf "$DEST.new"
install -d -m 0755 "$DEST.new"
install -m 0644 "$SRC/hs_authentik_sync.py" "$DEST.new/"
cp -r "$SRC/examples" "$DEST.new/"
cp "$SRC/CHANGELOG.md" "$SRC/README.md" "$SRC/LICENSE" "$DEST.new/" 2>/dev/null || true
chown -R root:root "$DEST.new"
rm -rf "$DEST"
mv "$DEST.new" "$DEST"
ln -sfn "$VERSION" "${PREFIX}/current.new"
mv -T "${PREFIX}/current.new" "${PREFIX}/current"

info "Konfiguration in ${ETC}"
install -d -m 0750 -o root -g "$SYNC_GROUP" "$ETC"
if [[ ! -e "$ETC/config.toml" ]]; then
    install -m 0640 -o root -g "$SYNC_GROUP" "$SRC/examples/config.toml" "$ETC/config.toml"
    echo "    config.toml angelegt (apply = false) – bitte pruefen"
fi
if [[ ! -e "$ETC/policy.template.hujson" ]]; then
    install -m 0640 -o root -g "$SYNC_GROUP" "$SRC/examples/policy.template.hujson" \
        "$ETC/policy.template.hujson"
    echo "    policy.template.hujson angelegt – durch die echte Policy ersetzen!"
fi
if [[ -e "$ETC/authentik_token" ]]; then
    chown root:root "$ETC/authentik_token"
    chmod 0600 "$ETC/authentik_token"
else
    echo "    authentik_token fehlt: Token nach $ETC/authentik_token schreiben (root 0600)"
fi

info "systemd-Units"
install -m 0644 "$SRC/packaging/systemd/${NAME}.service" "$UNIT_DIR/"
install -m 0644 "$SRC/packaging/systemd/${NAME}.timer" "$UNIT_DIR/"
systemctl daemon-reload

# Alte Versionen aufraeumen (die letzten 3 behalten).
find "$PREFIX" -mindepth 1 -maxdepth 1 -type d -name 'v*' -printf '%f\n' | sort -V | head -n -3 \
    | while read -r old; do [[ "$old" != "$VERSION" ]] && rm -rf "${PREFIX:?}/$old"; done

if [[ -e "$ETC/authentik_token" ]]; then
    info "Selbsttest (--check)"
    systemd-run --quiet --wait --pipe --collect \
        -p User="$SYNC_USER" -p Group="$SYNC_GROUP" \
        -p LoadCredential="authentik_token:$ETC/authentik_token" \
        -p StateDirectory="$NAME" \
        /usr/bin/python3 -I "${PREFIX}/current/hs_authentik_sync.py" \
        --config "$ETC/config.toml" --check \
        || die "Selbsttest fehlgeschlagen – Timer nicht aktiviert"
    systemctl enable --now "${NAME}.timer"
    info "Timer aktiv. Logs: journalctl -u ${NAME}.service"
else
    info "Timer NICHT aktiviert (Token fehlt). Danach erneut install.sh ausfuehren."
fi

info "Fertig: ${VERSION}"
