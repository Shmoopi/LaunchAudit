#!/bin/bash
# Cut a LaunchAudit release on this Mac: the local replacement for the GitHub
# "Release" and "Update Homebrew Cask" workflows.
#
#   ci/release.sh [TAG] [options]
#
# TAG defaults to v<MARKETING_VERSION> from project.yml and must already exist
# (git tag v1.2.3). The release is built from that tag, not from the working tree.
#
# Without --publish nothing leaves this Mac except the notarization upload to
# Apple: the script tests, signs, notarizes and packages into build/release/.
#
#   --publish         also push the tag, create the GitHub release with `gh`, and
#                     commit and push the updated Homebrew cask to main
#   --skip-notarize   sign and package only, for a dry run; cannot be combined
#                     with --publish
#   --skip-tests      do not run the test suite first
#   --cask-only       only sync Casks/launchaudit.rb to an already published
#                     release (add --publish to push it)
#
# Signing uses the Developer ID Application identity in your keychain, or
# CODE_SIGN_IDENTITY if set. Notarization uses a notarytool keychain profile,
# named by NOTARY_PROFILE (default: launchaudit-notary). Create it once with:
#
#   xcrun notarytool store-credentials launchaudit-notary \
#       --apple-id <apple id> --team-id <team id>
#
# No password or key is read from the environment or written to disk here.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

TAG=""
PUBLISH=0
NOTARIZE=1
TESTS=1
CASK_ONLY=0
NOTARY_PROFILE="${NOTARY_PROFILE:-launchaudit-notary}"
OUT_DIR="$REPO_ROOT/build/release"
CASK="Casks/launchaudit.rb"

while [ $# -gt 0 ]; do
    case "$1" in
        --publish) PUBLISH=1 ;;
        --skip-notarize) NOTARIZE=0 ;;
        --skip-tests) TESTS=0 ;;
        --cask-only) CASK_ONLY=1 ;;
        -h|--help) sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) fail "unknown option: $1 (see --help)" ;;
        *) [ -z "$TAG" ] || fail "more than one tag given"; TAG="$1" ;;
    esac
    shift
done

if [ "$PUBLISH" = 1 ] && [ "$NOTARIZE" = 0 ]; then
    fail "--publish needs a notarized build; drop --skip-notarize"
fi

cd "$REPO_ROOT" || exit 1

if [ -z "$TAG" ]; then
    TAG="v$(awk -F'"' '/MARKETING_VERSION:/ { print $2; exit }' project.yml)"
fi
# A tag name ends up in file names and commands; accept release-shaped ones only.
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
    || fail "unexpected tag name: $TAG (expected vX.Y.Z)"
VERSION="${TAG#v}"
DMG="$OUT_DIR/LaunchAudit-$TAG.dmg"
ZIP="$OUT_DIR/LaunchAudit-$TAG.zip"
SUMS="$OUT_DIR/LaunchAudit-$TAG.sha256"

# ── Homebrew cask ────────────────────────────────────────────────────────────

# Rewrite the cask's version and checksum for $TAG from the given archive, then
# commit it when the checkout is on main. Pushing is left to --publish.
update_cask() {
    local archive="$1" sha
    [[ "$TAG" == *-* ]] && { note "pre-release tag: the cask tracks stable versions only"; return 0; }

    sha="$(shasum -a 256 "$archive" | awk '{ print $1 }')"
    # Ruby, not sed, so nothing in a substituted value can end the expression.
    NEW_VERSION="$VERSION" NEW_SHA="$sha" ruby -e '
        path = ARGV.fetch(0)
        body = File.read(path)
        version = ENV.fetch("NEW_VERSION")
        sha = ENV.fetch("NEW_SHA")
        abort("unexpected version format: #{version}") unless version =~ /\A\d+\.\d+\.\d+\z/
        abort("unexpected sha format") unless sha =~ /\A[0-9a-f]{64}\z/
        body = body.sub(/^  version ".*"$/, %(  version "#{version}"))
        body = body.sub(/^  sha256 .*$/, %(  sha256 "#{sha}"))
        File.write(path, body)
    ' "$CASK"

    grep -q "PLACEHOLDER" "$CASK" && fail "the cask still contains a placeholder"
    grep -q "version \"$VERSION\"" "$CASK" || fail "the cask version was not updated"
    grep -Eq 'sha256 "[0-9a-f]{64}"' "$CASK" || fail "the cask checksum was not updated"
    ruby -c "$CASK" >/dev/null
    note "cask: version $VERSION, sha256 $sha"

    if git diff --quiet -- "$CASK"; then
        note "cask already up to date"
        return 0
    fi
    if [ "$(git rev-parse --abbrev-ref HEAD)" != "main" ]; then
        note "not on main: $CASK is updated but not committed"
        return 0
    fi
    # Only the cask, whatever else is staged or modified.
    git commit --quiet --only "$CASK" -m "Update Homebrew cask to $VERSION"
    note "committed: Update Homebrew cask to $VERSION"
    if [ "$PUBLISH" = 1 ]; then
        git pull --quiet --rebase --autostash origin main
        git push --quiet origin HEAD:main
        note "pushed the cask to origin/main"
    else
        note "not pushed (run with --publish, or: git push origin main)"
    fi
}

if [ "$CASK_ONLY" = 1 ]; then
    require_tool gh "Install it with: brew install gh"
    step "Syncing the cask to the published $TAG"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    gh release download "$TAG" --pattern "LaunchAudit-$TAG.zip" --dir "$tmp"
    update_cask "$tmp/LaunchAudit-$TAG.zip"
    exit 0
fi

# ── Preflight ────────────────────────────────────────────────────────────────

step "Checking tools and credentials"
check_build_tools
git rev-parse --verify --quiet "refs/tags/$TAG" >/dev/null \
    || fail "tag $TAG does not exist. Create it first: git tag $TAG"
note "tag $TAG -> $(git rev-parse --short "refs/tags/$TAG^{commit}")"

if [ -z "${CODE_SIGN_IDENTITY:-}" ]; then
    identities="$(security find-identity -v -p codesigning | grep "Developer ID Application" || true)"
    count="$(printf '%s' "$identities" | grep -c . || true)"
    [ "$count" -ge 1 ] || fail "no 'Developer ID Application' identity in the keychain"
    [ "$count" -eq 1 ] || fail "several Developer ID identities found; set CODE_SIGN_IDENTITY to one of them"
    CODE_SIGN_IDENTITY="$(printf '%s' "$identities" | sed 's/.*"\(.*\)".*/\1/')"
fi
DEVELOPMENT_TEAM="${DEVELOPMENT_TEAM:-$(printf '%s' "$CODE_SIGN_IDENTITY" | grep -oE '\([A-Z0-9]{10}\)' | tr -d '()')}"
[ -n "$DEVELOPMENT_TEAM" ] || fail "could not read the team ID from the identity; set DEVELOPMENT_TEAM"
note "signing as: $CODE_SIGN_IDENTITY"

if [ "$NOTARIZE" = 1 ]; then
    xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1 \
        || fail "notarytool profile '$NOTARY_PROFILE' is missing or rejected. Create it with:
       xcrun notarytool store-credentials $NOTARY_PROFILE --apple-id <apple id> --team-id $DEVELOPMENT_TEAM"
    note "notarization profile: $NOTARY_PROFILE"
fi

if [ "$PUBLISH" = 1 ]; then
    require_tool gh "Install it with: brew install gh"
    gh auth status >/dev/null 2>&1 || fail "gh is not signed in. Run: gh auth login"
    if gh release view "$TAG" >/dev/null 2>&1; then
        fail "a GitHub release for $TAG already exists (use --cask-only to resync the cask)"
    fi
fi

# ── Build ────────────────────────────────────────────────────────────────────

step "Staging the sources of $TAG"
stage_sources "refs/tags/$TAG"
generate_project

# Before anything slow: a tag that disagrees with MARKETING_VERSION would publish
# an archive under the wrong version, and the cask would look for a missing file.
app_version="$(cd "$SRC_DIR" && xcodebuild -project "$PROJECT" -target LaunchAudit \
    -configuration Release -showBuildSettings 2>/dev/null \
    | awk '$1 == "MARKETING_VERSION" { version = $3 } END { print version }')"
[ "$TAG" = "v$app_version" ] \
    || fail "tag $TAG does not match MARKETING_VERSION $app_version in project.yml at that tag"

if [ "$TESTS" = 1 ]; then
    step "Testing"
    run_tests
fi

step "Archiving (Release, signed)"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/export"
(cd "$SRC_DIR" && run_xcodebuild archive \
    -project "$PROJECT" \
    -scheme "$SCHEME" \
    -configuration Release \
    -archivePath "$OUT_DIR/LaunchAudit.xcarchive" \
    -derivedDataPath "$CI_DIR/DerivedData-release" \
    CODE_SIGN_IDENTITY="$CODE_SIGN_IDENTITY" \
    DEVELOPMENT_TEAM="$DEVELOPMENT_TEAM" \
    CODE_SIGN_STYLE=Manual \
    OTHER_CODE_SIGN_FLAGS="--timestamp --options runtime")

APP="$OUT_DIR/export/LaunchAudit.app"
cp -R "$OUT_DIR/LaunchAudit.xcarchive/Products/Applications/LaunchAudit.app" "$OUT_DIR/export/"

built_version="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$APP/Contents/Info.plist")"
[ "$TAG" = "v$built_version" ] || fail "built app is $built_version but the tag is $TAG"
codesign --verify --deep --strict "$APP"
note "built LaunchAudit $built_version"

# ── Notarize and package ─────────────────────────────────────────────────────

notarize() {
    xcrun notarytool submit "$1" --keychain-profile "$NOTARY_PROFILE" --wait --timeout 30m
}

if [ "$NOTARIZE" = 1 ]; then
    step "Notarizing the app"
    ditto -c -k --keepParent "$APP" "$OUT_DIR/LaunchAudit-notarize.zip"
    notarize "$OUT_DIR/LaunchAudit-notarize.zip"
    rm -f "$OUT_DIR/LaunchAudit-notarize.zip"
    xcrun stapler staple "$APP"
    spctl --assess --type exec --verbose=2 "$APP"
    xcrun stapler validate "$APP"
fi

step "Packaging"
hdiutil create -quiet -volname "LaunchAudit" -srcfolder "$OUT_DIR/export" -ov -format UDZO "$DMG"
if [ "$NOTARIZE" = 1 ]; then
    notarize "$DMG"
    xcrun stapler staple "$DMG"
fi
# After stapling, so the archive carries the ticket.
(cd "$OUT_DIR/export" && ditto -c -k --keepParent LaunchAudit.app "$ZIP")
(cd "$OUT_DIR" && shasum -a 256 "$(basename "$DMG")" "$(basename "$ZIP")" > "$SUMS")
cat "$SUMS"

if [ "$NOTARIZE" = 0 ]; then
    step "Dry run finished: signed, NOT notarized, not published"
    note "$OUT_DIR"
    exit 0
fi

# ── Publish ──────────────────────────────────────────────────────────────────

if [ "$PUBLISH" = 0 ]; then
    step "Release built; nothing published"
    note "$OUT_DIR"
    note "to publish it: ci/release.sh $TAG --publish"
    exit 0
fi

step "Publishing $TAG to GitHub"
git push --quiet origin "refs/tags/$TAG"
prerelease=()
[[ "$TAG" == *-* ]] && prerelease=(--prerelease)
gh release create "$TAG" "$DMG" "$ZIP" "$SUMS" \
    --verify-tag --generate-notes --title "$TAG" ${prerelease[@]+"${prerelease[@]}"}

step "Updating the Homebrew cask"
update_cask "$ZIP"

step "Released $TAG"
