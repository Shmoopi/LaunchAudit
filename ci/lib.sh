#!/bin/bash
# Shared by ci/build.sh and ci/release.sh. Sourced, not run.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CI_DIR="$REPO_ROOT/build/ci"
PROJECT="LaunchAudit.xcodeproj"
SCHEME="LaunchAudit"

# The XcodeGen release the committed project is generated with. A different
# version can emit a different project, so it is a warning, not a guess.
XCODEGEN_VERSION="2.49.1"

if [ -t 1 ]; then
    bold() { printf '\033[1m%s\033[0m' "$*"; }
    red() { printf '\033[31m%s\033[0m' "$*"; }
else
    bold() { printf '%s' "$*"; }
    red() { printf '%s' "$*"; }
fi

step() { printf '\n%s\n' "$(bold "==> $*")"; }
note() { printf '    %s\n' "$*"; }
fail() { printf '%s %s\n' "$(red "error:")" "$*" >&2; exit 1; }

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "$1 is not installed. $2"
}

check_build_tools() {
    require_tool xcodebuild "Install Xcode 27 or later."
    require_tool xcodegen "Install it with: brew install xcodegen"
    local version
    version="$(xcodegen --version 2>/dev/null | awk '{ print $NF }')"
    if [ "$version" != "$XCODEGEN_VERSION" ]; then
        note "warning: xcodegen $version is installed; the project expects $XCODEGEN_VERSION"
    fi
    note "$(xcodebuild -version | tr '\n' ' ')"
}

# Pipe xcodebuild through xcbeautify when it is installed. Callers rely on
# `pipefail`, set above, so a failed build is never hidden by the formatter.
run_xcodebuild() {
    if command -v xcbeautify >/dev/null 2>&1; then
        xcodebuild "$@" | xcbeautify --quiet
    else
        xcodebuild "$@" -quiet
    fi
}

# Copy what a fresh clone would contain into a staging folder, so the build
# cannot pass only because of an ignored local file, and so `xcodegen generate`
# never rewrites the project in the working tree.
#
#   stage_sources worktree   tracked files plus new, not-ignored ones, as they are now
#   stage_sources <ref>      exactly the files of that commit or tag
stage_sources() {
    local what="$1" dest="$CI_DIR/src"
    rm -rf "$dest"
    mkdir -p "$dest"
    if [ "$what" = "worktree" ]; then
        # Tracked files deleted in the working tree are still listed; skip them.
        (cd "$REPO_ROOT" && git ls-files -z --cached --others --exclude-standard \
            | while IFS= read -r -d '' file; do
                  if [ -e "$file" ] || [ -L "$file" ]; then printf '%s\0' "$file"; fi
              done \
            | tar -cf - --null -T -) | tar -x -C "$dest"
    else
        (cd "$REPO_ROOT" && git archive --format=tar "$what") | tar -x -C "$dest"
    fi
    SRC_DIR="$dest"
}

generate_project() {
    (cd "$SRC_DIR" && xcodegen generate --quiet)
}

run_tests() {
    (cd "$SRC_DIR" && run_xcodebuild test \
        -project "$PROJECT" \
        -scheme "$SCHEME" \
        -configuration Debug \
        -destination 'platform=macOS' \
        -derivedDataPath "$CI_DIR/DerivedData" \
        CODE_SIGNING_ALLOWED=NO)
}
