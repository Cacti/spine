#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Project contributor history: CONTRIBUTORS.md.
set -euo pipefail

echo "=== cppcheck ==="
# Keep these options in step with the cppcheck job in .github/workflows/ci.yml.
cppcheck \
  --include=config/config.h \
  --enable=all \
  --std=c11 \
  --error-exitcode=1 \
  --suppress=missingInclude \
  --suppress=missingIncludeSystem \
  --suppress=normalCheckLevelMaxBranches \
  --suppress=checkLevelNormal \
  --suppress=unmatchedSuppression \
  --suppress=unusedFunction \
  --suppress=checkersReport \
  --suppress=variableScope \
  --suppress=unreadVariable \
  --suppress=unusedStructMember \
  --suppress=staticFunction \
  --suppress=constVariablePointer \
  --suppress=redundantAssignment \
  --suppress=toomanyconfigs \
  --library=scripts/cppcheck/spine.cfg \
  -I. -Isrc -Ivendor/uthash \
  src 2>&1 | tee /tmp/cppcheck.txt

if [[ "${VERIFY_CPPCHECK_ONLY:-0}" == "1" ]]; then
  exit 0
fi

echo ""
echo "=== scan-build ==="
make clean
# As in .github/workflows/static-analysis.yml, dead stores are left to clang-tidy.
scan-build -o /tmp/scan-results --status-bugs \
  -disable-checker deadcode.DeadStores make -j"$(nproc)" 2>&1

echo ""
echo "=== smoke tests ==="
./spine --help > /dev/null 2>&1
echo "spine --help: OK"
./spine --version > /dev/null 2>&1
echo "spine --version: OK"

echo ""
echo "=== All checks passed ==="
