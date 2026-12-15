#!/usr/bin/env bash
# Install the exact pinned Dafny + Z3 toolchain declared in witness-toolchain.lock
# into .toolchain/ (matches local dev and CI identically so cache keys align).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${REPO_ROOT}/witness-toolchain.lock"
TOOLCHAIN_DIR="${REPO_ROOT}/.toolchain"

if [[ ! -f "${LOCK_FILE}" ]]; then
  echo "Error: ${LOCK_FILE} not found." >&2
  exit 1
fi

DAFNY_VERSION="$(python3 -c "import tomllib; print(tomllib.load(open('${LOCK_FILE}', 'rb'))['dafny_version'])")"
OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64)  ASSET="dafny-${DAFNY_VERSION}-arm64-macos-13.zip" ;;
  Darwin:x86_64) ASSET="dafny-${DAFNY_VERSION}-x64-macos-13.zip" ;;
  Linux:x86_64)  ASSET="dafny-${DAFNY_VERSION}-x64-ubuntu-22.04.zip" ;;
  *)
    echo "Error: unsupported platform ${OS}:${ARCH}. Check witness-toolchain.lock for release assets." >&2
    exit 1
    ;;
esac

if [[ -x "${TOOLCHAIN_DIR}/dafny/dafny" ]]; then
  INSTALLED="$("${TOOLCHAIN_DIR}/dafny/dafny" --version 2>/dev/null | head -n 1 || true)"
  if [[ "${INSTALLED}" == "${DAFNY_VERSION}"* ]]; then
    echo "Pinned Dafny ${DAFNY_VERSION} already installed at ${TOOLCHAIN_DIR}/dafny/dafny"
    exit 0
  fi
fi

EXPECTED_SHA="$(python3 -c "import tomllib; print(tomllib.load(open('${LOCK_FILE}', 'rb')).get('checksums', {}).get('${ASSET}', ''))")"
URL="https://github.com/dafny-lang/dafny/releases/download/v${DAFNY_VERSION}/${ASSET}"
TMP_ZIP="$(mktemp /tmp/witness-dafny-XXXXXX.zip)"
trap 'rm -f "${TMP_ZIP}"' EXIT

echo "Fetching pinned Dafny ${DAFNY_VERSION} (${ASSET})..."
curl -fsSL -o "${TMP_ZIP}" "${URL}"

if [[ -z "${EXPECTED_SHA}" ]]; then
  echo "Error: missing SHA-256 checksum for ${ASSET} in ${LOCK_FILE}." >&2
  exit 1
fi

ACTUAL_SHA="$(python3 -c "import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], 'rb').read()).hexdigest())" "${TMP_ZIP}")"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  echo "Error: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
  exit 1
fi
echo "Verified SHA-256 (${EXPECTED_SHA})."

rm -rf "${TOOLCHAIN_DIR}/dafny"
mkdir -p "${TOOLCHAIN_DIR}"
unzip -q -o "${TMP_ZIP}" -d "${TOOLCHAIN_DIR}"
chmod +x "${TOOLCHAIN_DIR}/dafny/dafny"

echo "Installed Dafny $("${TOOLCHAIN_DIR}/dafny/dafny" --version) at ${TOOLCHAIN_DIR}/dafny/dafny"
