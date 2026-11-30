#!/bin/bash
#
# git-up.sh - update oscam-smod from oscam trunk (via the oscam-emu mirror)
#
# Replaces svn-up.sh: trunk is no longer maintained in SVN but in git
# (https://git.streamboard.info/common/oscam). The emulator is maintained on
# top of trunk by https://github.com/oscam-mirror/oscam-emu, so we merge that.
#
# Usage: scripts/git-up.sh [--trunk-only] [target-commit]
#   --trunk-only   merge plain trunk instead of the oscam-emu mirror
#   target-commit  merge up to this commit/tag (default: latest)
#
# On branches whose name contains "family-cak7" the Nagra CAK7 files are kept
# as they are (family forum patch); trunk changes to them are skipped and listed.
# On any other conflict the script stops; resolve, "git add", "git commit".

set -e
cd "$(git rev-parse --show-toplevel)"

TRUNK_URL="https://git.streamboard.info/common/oscam.git"
EMU_URL="https://github.com/oscam-mirror/oscam-emu.git"
CAK7_FILES="reader-nagracak7.c reader-nagra-common.c reader-nagra-common.h reader-nagra.c csctapi/icc_async.c"

SOURCE=emu
if [ "$1" = "--trunk-only" ]; then SOURCE=trunk; shift; fi

git remote get-url trunk >/dev/null 2>&1 || git remote add trunk "$TRUNK_URL"
git remote get-url emu   >/dev/null 2>&1 || git remote add emu "$EMU_URL"

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
	echo "Working tree not clean - commit or stash first." >&2
	exit 1
fi

echo "Fetching trunk ..."
git fetch --quiet --tags trunk master
if [ "$SOURCE" = "emu" ]; then
	echo "Fetching oscam-emu mirror ..."
	git fetch --quiet --no-tags emu master
fi

TARGET=${1:-$SOURCE/master}
if git merge-base --is-ancestor "$TARGET" HEAD; then
	echo "Already up to date ($(git rev-parse --short "$TARGET"))."
	exit 0
fi

# trunk revision of the target: CS_VERSION in globals.h ends with the revision
REV=$(git show "$TARGET:globals.h" | sed -n 's/^#define CS_VERSION[[:space:]]*"[^"]*-\([0-9]*\)".*/\1/p' | head -1)
echo "Merging $SOURCE $(git rev-parse --short "$TARGET") (trunk r${REV:-?}) ..."

BRANCH=$(git branch --show-current)
if git merge --no-ff --no-commit "$TARGET" -m "[trunk] Sync with r${REV:-?}"; then
	:
fi

if [[ "$BRANCH" == *family-cak7* ]]; then
	for f in $CAK7_FILES; do
		if ! git diff --quiet HEAD -- "$f" 2>/dev/null || git ls-files -u -- "$f" | grep -q .; then
			git checkout HEAD -- "$f"
			git add -- "$f"
			echo "  kept family CAK7 version of $f (trunk changes skipped)"
		fi
	done
fi

if git ls-files -u | grep -q .; then
	echo
	echo "Conflicts - resolve these files, then 'git add' them and 'git commit':"
	git diff --name-only --diff-filter=U | sed 's/^/  /'
	exit 2
fi

git commit --no-edit
echo "Done: now at trunk r${REV:-?}."
