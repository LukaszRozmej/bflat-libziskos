#!/bin/bash
# Differential test of the patched zisklib secp256r1 verification on the host.
# Usage: ZISK_REF=v1.4.0-alpha tests/secp256r1/run.sh [test_verify.py args...]
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$(cd "${HERE}/../../build" && pwd)"
ZISK_DIR="${HERE}/target/zisk"
SECP="ziskos/entrypoint/src/zisklib/lib/secp256r1"

python3 -B -m unittest discover -s "${HERE}" -p test_verify.py

rm -rf "${ZISK_DIR}"
git init -q "${ZISK_DIR}"
git -C "${ZISK_DIR}" fetch -q --depth=1 https://github.com/0xPolygonHermez/zisk.git "${ZISK_REF:?ZISK_REF is not set}"
git -C "${ZISK_DIR}" checkout -q --detach FETCH_HEAD
git -C "${ZISK_DIR}" apply "${BUILD}/secp256r1/secp256r1.patch"

rm -rf "${HERE}/src/secp"
mkdir -p "${HERE}/src/secp"
for f in constants curve ecdsa field scalar; do
    cp "${ZISK_DIR}/${SECP}/${f}.rs" "${HERE}/src/secp/"
done
cp "${BUILD}/secp256r1/straus.rs" "${BUILD}/secp256r1/g_tables.rs" "${HERE}/src/secp/"

cargo build --release --quiet --manifest-path "${HERE}/Cargo.toml"
EXE="${HERE}/target/release/harness"
[ -f "${EXE}.exe" ] && EXE="${EXE}.exe"
python3 "${HERE}/test_verify.py" "${EXE}" "$@"
