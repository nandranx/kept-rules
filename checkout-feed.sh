#!/usr/bin/env bash
# Read the output branch as data. No code or links from it enter the checkout.
set -euo pipefail
git init -q -b scoped-feed "$1"
cd "$1"
git remote add origin "$2"
if git ls-remote --exit-code origin refs/heads/scoped-feed >/dev/null; then
  git fetch -q --depth=1 origin refs/heads/scoped-feed
  git ls-tree -rz FETCH_HEAD | python3 -c '
import re, sys
for entry in sys.stdin.buffer.read().split(b"\0"):
    if entry and not re.fullmatch(rb"100644 blob [a-f0-9]+\t(signer\.json|snapshot\.json|v2/(head\.json|(diffs|snapshots)/[1-9][0-9]*\.json))",entry):
        sys.exit("Unexpected file in scoped output branch")'
  git reset -q --hard FETCH_HEAD
else
  result=$?
  [[ $result == 2 ]] || exit "$result"
fi
