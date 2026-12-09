#!/usr/bin/env bash
# Build dist/Locksmith-windows-x64.exe from Linux, using Windows Python under Wine.
#
# The .exe is produced by the real Windows builds of Python, Qt, cryptography and
# PyInstaller (pinned and checksum/hash verified), so it is a genuine Windows program.
# Wine only hosts the build. The test suite and the .exe's self-test run under Wine too;
# a final check on real Windows is still recommended before sharing.
#
# Host requirements: wine (64-bit), curl, python3, sha256sum, gpg.
# RELEASE_COMMIT must name the clean source commit; RELEASE_SIGNING_KEY identifies
# the publisher's signing key. Run only in an isolated release checkout.
set -euo pipefail

PYTHON_VERSION="3.14.7"
PYTHON_NUPKG_SHA=46a4da5529a92d18ff894911f6e6033a8253198d705b8161bf28c9123c87d46b

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
TOOLS="$BUILD/tools"
WINPY_DIR="$BUILD/win/python"
export WINEPREFIX="$BUILD/wine" WINEDEBUG=-all WINEARCH=win64
cd "$ROOT"
EXE="$BUILD/win/dist/Locksmith.exe"
OUT="dist/Locksmith-windows-x64.exe"
COMMIT=$(git rev-parse --verify HEAD)
: "${RELEASE_COMMIT:?Set RELEASE_COMMIT to the intended full commit ID}"
: "${RELEASE_SIGNING_KEY:?Set RELEASE_SIGNING_KEY to the release signing fingerprint}"
check_source() {
    [[ "$COMMIT" == "$RELEASE_COMMIT" && "$(git rev-parse HEAD)" == "$COMMIT" && -z "$(git status --porcelain --untracked-files=all)" ]] || {
        echo "Release requires a clean checkout at $RELEASE_COMMIT" >&2; exit 1;
    }
}
check_source
[[ ${SKIP_TESTS:-0} == 0 ]] || { echo 'Release tests cannot be skipped' >&2; exit 1; }
# Same inputs, same .exe: fixed file times and hash seed (as in build_appimage.sh).
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 1767225600)}"
export SOURCE_DATE_EPOCH PYTHONHASHSEED=0

for tool in wine curl python3 sha256sum gpg; do
    command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done
mkdir -p "$TOOLS"
# After preflight only. Never put a new digest next to an old executable. Keep
# previously published files for inspection, outside the publication directory.
archive=''
for old in "$OUT" "$OUT.sha256" "$OUT.sha256.asc" "$OUT.provenance"; do
    if [[ -e $old ]]; then
        if [[ -z ${archive:-} ]]; then archive=$(mktemp -d "$BUILD/previous-windows.XXXXXX"); fi
        mv -- "$old" "$archive/"
    fi
done
rm -f -- "$EXE"

NUPKG="$TOOLS/python-$PYTHON_VERSION.nupkg"
if [ ! -f "$NUPKG" ] || ! echo "$PYTHON_NUPKG_SHA  $NUPKG" | sha256sum -c --status; then
    echo "==> Downloading Windows Python $PYTHON_VERSION"
    curl -fsSL -o "$NUPKG.part" "https://api.nuget.org/v3-flatcontainer/python/$PYTHON_VERSION/python.$PYTHON_VERSION.nupkg"
    echo "$PYTHON_NUPKG_SHA  $NUPKG.part" | sha256sum -c --status || { rm -f "$NUPKG.part"; echo "Checksum mismatch" >&2; exit 1; }
    mv "$NUPKG.part" "$NUPKG"
fi

if [ ! -x "$WINPY_DIR/tools/python.exe" ] || ! grep -q "$PYTHON_VERSION" "$WINPY_DIR/.version" 2>/dev/null; then
    echo "==> Preparing Windows Python $PYTHON_VERSION"
    rm -rf "$WINPY_DIR" && mkdir -p "$WINPY_DIR"
    python3 -c "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); [z.extract(n, sys.argv[2]) for n in z.namelist() if n.startswith('tools/')]" "$NUPKG" "$WINPY_DIR"
    echo "$PYTHON_VERSION" > "$WINPY_DIR/.version"
fi
wineboot -i >/dev/null 2>&1 || true
PY=(wine "$WINPY_DIR/tools/python.exe" -X utf8)

echo "==> Installing locked dependencies (Windows wheels)"
"${PY[@]}" -m pip install -q --disable-pip-version-check --no-warn-script-location \
    --require-hashes --only-binary=:all: -r packaging/requirements.lock

# Qt needs icuuc.dll, which Windows 10 1903+ provides and Wine does not. Install a stub
# into the Wine prefix only (see packaging/windows/icu_stub.py); it is never bundled.
SYS32="$WINEPREFIX/drive_c/windows/system32"
python3 packaging/windows/icu_stub.py "$SYS32/icuuc.dll" \
    ucnv_cbFromUWriteUChars ucnv_cbToUWriteUChars ucnv_close ucnv_countAvailable ucnv_fromUCountPending \
    ucnv_fromUnicode ucnv_getAvailableName ucnv_getFromUCallBack ucnv_getMaxCharSize ucnv_getName \
    ucnv_getStandardName ucnv_getToUCallBack ucnv_open ucnv_reset ucnv_setFromUCallBack ucnv_setToUCallBack \
    ucnv_toUCountPending ucnv_toUnicode UCNV_FROM_U_CALLBACK_SUBSTITUTE UCNV_TO_U_CALLBACK_SUBSTITUTE

echo "==> Running tests with Windows Python"
QT_QPA_PLATFORM=offscreen "${PY[@]}" -m pytest -q -p no:cacheprovider tests

echo "==> Generating icon and version resource"
"${PY[@]}" packaging/windows/make_resources.py 2>/dev/null

echo "==> Freezing with PyInstaller"
"${PY[@]}" -m PyInstaller --noconfirm --clean --log-level WARN \
    --distpath "$BUILD/win/dist" --workpath "$BUILD/win/work" packaging/windows/locksmith-windows.spec

[ -f "$EXE" ] || { echo "PyInstaller did not produce Locksmith.exe" >&2; exit 1; }
# Inspect what is actually inside the finished .exe.
"${PY[@]}" -c "
import sys
import pefile
from locksmith import __version__
from PyInstaller.archive.readers import CArchiveReader
p = pefile.PE(sys.argv[1])
v = p.VS_FIXEDFILEINFO[0]
expected = tuple(map(int, __version__.split('.'))) + (0,)
for hi, lo in ((v.FileVersionMS, v.FileVersionLS), (v.ProductVersionMS, v.ProductVersionLS)):
    if (hi >> 16, hi & 65535, lo >> 16, lo & 65535) != expected:
        sys.exit('Executable version does not match source')
names = [n.lower() for n in CArchiveReader(sys.argv[1]).toc]
bad = [n for n in names if n.rsplit('\\\\', 1)[-1].rsplit('/', 1)[-1] in ('icuuc.dll', 'icuin.dll', 'icu.dll')]
sys.exit('The Wine-only ICU stub ended up in the bundle: ' + ', '.join(bad) if bad else 0)
" "$EXE"

echo "==> Self-testing the .exe (under Wine)"
QT_QPA_PLATFORM=offscreen wine "$EXE" --self-test
check_source
mkdir -p dist
stage=$(mktemp -d dist/.windows-release.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
name=${OUT##*/}
cp -- "$EXE" "$stage/$name"
printf 'commit=%s\npython=%s\n' "$COMMIT" "$PYTHON_VERSION" > "$stage/$name.provenance"
(cd "$stage" && sha256sum "$name" "$name.provenance" > "$name.sha256" &&
 gpg --batch --local-user "$RELEASE_SIGNING_KEY" --armor --detach-sign "$name.sha256")
mv -- "$stage/$name.provenance" "$stage/$name.sha256" "$stage/$name.sha256.asc" dist/
mv -- "$stage/$name" "$OUT"
echo "==> Built $OUT ($(du -h "$OUT" | cut -f1)), SHA-256 in $OUT.sha256"
