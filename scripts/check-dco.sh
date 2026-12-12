#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Project contributor history: CONTRIBUTORS.md.
# Verify that every commit in a revision range has a Signed-off-by trailer
# matching that commit's author. This enforces the Developer Certificate of
# Origin without granting a third-party action access to the repository.
set -euo pipefail

if [[ $# -ne 1 || -z $1 ]]; then
	echo "usage: $0 <git-revision-range>" >&2
	exit 2
fi

range=$1
failures=0

# Dependabot cannot sign off its own commits. Exempt only its exact author
# identity; every other commit, including a human commit that claims a bot
# name with a different address, still needs a matching trailer. The match
# uses commit metadata, which a committer can set, so it guards against
# mistakes; review of the pull request still covers the rest.
dependabot='dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>'

while IFS= read -r commit; do
	author=$(git show -s --format='%an <%ae>' "$commit")
	if [[ $author == "$dependabot" ]]; then
		continue
	fi
	# Capture the trailers first: under pipefail, grep -q exiting early can
	# SIGPIPE the writer and turn a match into a false failure.
	trailers=$(git show -s --format='%B' "$commit" | git interpret-trailers --parse)
	if ! grep -Fqi "Signed-off-by: $author" <<<"$trailers"; then
		echo "${commit}: missing Signed-off-by: ${author}" >&2
		failures=$((failures + 1))
	fi
done < <(git rev-list --reverse "$range")

if ((failures > 0)); then
	echo "$failures commit(s) failed the DCO check." >&2
	exit 1
fi

echo "All commits in $range have matching Signed-off-by trailers."
