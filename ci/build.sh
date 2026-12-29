#!/bin/bash
# Build and test LaunchAudit on this Mac: the local replacement for the GitHub
# "Build" workflow, which now only runs this script when started by hand.
#
#   ci/build.sh            build and test the working tree as a fresh clone would see it
#   ci/build.sh --head     build and test the last commit only
#   ci/build.sh --ref REF  build and test a commit, branch or tag
#
# Sources are staged under build/ci first, so ignored local files (such as the
# demo data provider) take no part and the checked-in project is not rewritten.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

what="worktree"
while [ $# -gt 0 ]; do
    case "$1" in
        --head) what="HEAD" ;;
        --ref) [ $# -ge 2 ] || fail "--ref needs a commit, branch or tag"; what="$2"; shift ;;
        -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) fail "unknown option: $1 (see --help)" ;;
    esac
    shift
done

step "Checking tools"
check_build_tools

step "Staging sources ($what)"
stage_sources "$what"
note "$SRC_DIR"

step "Generating the Xcode project"
generate_project

step "Building"
(cd "$SRC_DIR" && run_xcodebuild build \
    -project "$PROJECT" \
    -scheme "$SCHEME" \
    -configuration Debug \
    -destination 'platform=macOS' \
    -derivedDataPath "$CI_DIR/DerivedData" \
    CODE_SIGNING_ALLOWED=NO)

step "Testing"
run_tests

step "Build and tests passed"
