#!/usr/bin/env bash
# Populates a "filepool" folder that GASLUX can use instead of downloading its files.
# Run it once on a computer with a fast Internet connection, then copy the folder
# next to GASLUX.exe. Requires: bash, curl, openssl, sha256sum, base64 and python3.
set -Eeuo pipefail

CHANNEL="main"
OUTPUT="filepool"
GENERATION="v2"

# Copy of Scripts/config/Libertix.CatalogPublicKey.xml, the key Libertix itself uses
# to verify catalog.json. Update both together if the signing key ever changes.
CATALOG_PUBLIC_KEY='-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAwmjATat/gaGtA3Ch9EtW
ysxRzDSPfPQl2KyKlqPPkYS5ZEhYZ9avSOthiYposAsIv0iAgnBOmCP6qoCMPEHT
bO5BqTxR77N9wP0UBwtu++xfkrIIrIa6fo2BxrErUjjqSZevpQafbCyoQX+lLpJ6
MygGG1X1QzemJ/iB/C29TA7NfSjrfxb9+Fg6nMsYdeT0B/84oySd5UlfOH33Rog+
/4vB1SQzkKqHr9hsmvRdsZcCNznyPtTeTPFrztUlexoz5j7R2I4nSO5LwbgEcU6g
K9e1DI7/XOv4ZZ7KtBaB8pAspljz325gmZTTMt30u3SUMZqnRNTcjUeosiKuzKMa
wGXVQMTAwty3lbCI/0yLpwRmyrhcSB/0wnx+X7/haETNJk+ncRItutSSqgGYXrQa
JbriqGaPBuFtO4SCLpAnhL0fZagqB3wzCYUxAnEYeA9MI8NuAysc6C6SEXYrsG0G
D7HJQnVyPuvXK3QNHcXPpCaMCjqTHz/MAiBtIn7f2eY/AgMBAAE=
-----END PUBLIC KEY-----'

usage() {
    cat <<EOF
Usage: $0 [--channel main|dev] [--generation v2|legacy] [--output DIRECTORY]

  --channel     Release channel (default: main). Use "dev" for dev_<commit>.
  --generation  v2 for GASLUX (default); legacy for pre-transition clients.
  --output      Folder to create or complete (default: ./filepool).

Files that are already present and valid are kept and not downloaded again.
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while (( $# )); do
    case "$1" in
        --channel) [[ $# -ge 2 ]] || die "--channel needs a value"; CHANNEL="$2"; shift 2 ;;
        --generation) [[ $# -ge 2 ]] || die "--generation needs a value"; GENERATION="$2"; shift 2 ;;
        --output) [[ $# -ge 2 ]] || die "--output needs a value"; OUTPUT="$2"; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[[ "$CHANNEL" == "main" || "$CHANNEL" == "dev" ]] || die "The channel must be main or dev."
[[ "$GENERATION" == "v2" || "$GENERATION" == "legacy" ]] || die "The generation must be v2 or legacy."
for tool in curl openssl sha256sum base64 python3; do
    command -v "$tool" >/dev/null || die "Missing required tool: $tool"
done

BASE_URL="https://lmhdez.github.io/gaslux/$CHANNEL"
if [[ "$GENERATION" == "v2" ]]; then BASE_URL="$BASE_URL/v2"; fi
mkdir -p -- "$OUTPUT"
WORK="$OUTPUT/.populate-filepool.$$.$RANDOM"
(umask 077; mkdir -- "$WORK")
trap 'rm -rf -- "$WORK"' EXIT

echo "Downloading the signed $CHANNEL/$GENERATION catalog..."
curl -fsSL --retry 3 -o "$WORK/catalog.json" "$BASE_URL/catalog.json"
curl -fsSL --retry 3 -o "$WORK/catalog.json.sig" "$BASE_URL/catalog.json.sig"
printf '%s\n' "$CATALOG_PUBLIC_KEY" >"$WORK/key.pem"
base64 -d "$WORK/catalog.json.sig" >"$WORK/signature.bin" || die "The catalog signature is not valid Base64."
openssl dgst -sha256 -verify "$WORK/key.pem" -signature "$WORK/signature.bin" \
    "$WORK/catalog.json" >/dev/null || die "The catalog signature is invalid."
echo "Catalog signature verified."

# One line per artifact: kind, file name, size, SHA-256, URL, display name.
# Relative URLs are resolved against the selected catalogue generation.
python3 - "$WORK/catalog.json" "$BASE_URL" >"$WORK/artifacts.tsv" <<'PY'
import json, re, sys
catalog = json.load(open(sys.argv[1], encoding="utf-8"))
base = sys.argv[2]
artifacts = catalog["artifacts"]
rows = [("required", item, item["fileName"]) for item in
        [artifacts["wpf"], *artifacts["miniIso"].values(), *artifacts["support"].values()]]
rows += [("distribution", {"fileName": d["isoInstallerFileName"], "sizeBytes": d["isoInstallerSizeBytes"],
          "sha256": d["isoInstallerSha256"], "url": d["isoInstaller"]}, d["name"])
         for d in catalog["distributions"]]
for kind, item, label in rows:
    name, url = item["fileName"], item["url"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        sys.exit(f"Unsafe file name in the catalog: {name}")
    if not re.match(r"https?://", url):
        url = base + "/" + url.lstrip("/")
    print("\t".join((kind, name, str(item["sizeBytes"]), item["sha256"].lower(), url, label)))
PY
mapfile -t ARTIFACTS <"$WORK/artifacts.tsv"
(( ${#ARTIFACTS[@]} )) || die "The catalog lists no files."

DISTRIBUTIONS=()
for row in "${ARTIFACTS[@]}"; do
    IFS=$'\t' read -r kind name _ _ _ label <<<"$row"
    if [[ "$kind" == "distribution" ]]; then
        DISTRIBUTIONS+=("$name|$label")
    fi
done

echo
echo "Distribution ISO images are optional: GASLUX downloads a missing one"
echo "when that distribution is chosen. All other files are always required."
echo "  1) All distributions"
for index in "${!DISTRIBUTIONS[@]}"; do
    echo "  $((index + 2))) ${DISTRIBUTIONS[index]#*|} only"
done
NONE_CHOICE=$(( ${#DISTRIBUTIONS[@]} + 2 ))
echo "  $NONE_CHOICE) No distribution ISO (required files only)"
read -r -p "Choice [1]: " CHOICE
CHOICE="${CHOICE:-1}"
[[ "$CHOICE" =~ ^[0-9]+$ ]] && (( CHOICE >= 1 && CHOICE <= NONE_CHOICE )) || die "Invalid choice: $CHOICE"

is_selected() {
    local name="$1"
    (( CHOICE == 1 )) && return 0
    (( CHOICE == NONE_CHOICE )) && return 1
    [[ "${DISTRIBUTIONS[CHOICE - 2]%%|*}" == "$name" ]]
}

file_is_valid() {
    local path="$1" size="$2" sha256="$3"
    [[ -f "$path" && ! -L "$path" ]] || return 1
    [[ "$(stat -c %s -- "$path")" == "$size" ]] || return 1
    [[ "$(sha256sum -- "$path" | cut -d' ' -f1)" == "$sha256" ]]
}

download() {
    local url="$1" path="$2" size="$3" sha256="$4"
    local partial="$path.partial" status=0
    # Resume an interrupted download. Restart only when resuming is impossible: the
    # server refuses byte ranges (curl 33) or the partial file is already too large.
    curl -fL --retry 3 --progress-bar -C - -o "$partial" "$url" || status=$?
    if (( status == 33 )) ||
        { (( status != 0 )) && [[ -f "$partial" ]] && (( $(stat -c %s -- "$partial") >= size )); }; then
        rm -f -- "$partial"
        status=0
        curl -fL --retry 3 --progress-bar -o "$partial" "$url" || status=$?
    fi
    # Keep a partial file after a network error so the next run resumes it.
    (( status == 0 )) || return 1
    if ! file_is_valid "$partial" "$size" "$sha256"; then
        rm -f -- "$partial"
        echo "ERROR: $(basename -- "$path") does not match the catalog size or SHA-256." >&2
        return 1
    fi
    mv -f -- "$partial" "$path"
}

FAILED=0
for row in "${ARTIFACTS[@]}"; do
    IFS=$'\t' read -r kind name size sha256 url label <<<"$row"
    path="$OUTPUT/$name"
    if [[ "$kind" == "distribution" ]] && ! is_selected "$name"; then
        # The installer verifies every distribution ISO found in the folder.
        if [[ -e "$path" ]] && ! file_is_valid "$path" "$size" "$sha256"; then
            echo "ERROR: $name ($label) is present but outdated or corrupt." >&2
            echo "       Delete it or select it so that it is downloaded again." >&2
            FAILED=1
        fi
        continue
    fi
    if file_is_valid "$path" "$size" "$sha256"; then
        echo "OK      $name (already present and verified)"
        continue
    fi
    echo "GET     $name ($(( size / 1048576 )) MiB) from $url"
    if download "$url" "$path" "$size" "$sha256"; then
        echo "OK      $name (downloaded and verified)"
    else
        echo "ERROR: Could not obtain $name." >&2
        FAILED=1
    fi
done

echo
if (( FAILED )); then
    echo "The folder is NOT ready: fix the errors above and run the script again."
    exit 1
fi
# The catalog is written last, only once every file it requires has been verified.
cp -f -- "$WORK/catalog.json" "$OUTPUT/catalog.json"
cp -f -- "$WORK/catalog.json.sig" "$OUTPUT/catalog.json.sig"
echo "The folder is ready: $(cd -- "$OUTPUT" && pwd)"
echo "Copy it next to GASLUX.exe with the name \"filepool\"."
