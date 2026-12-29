# This file is generated on release.
#
# `ci/release.sh --publish` rewrites `version` and `sha256` after creating a release,
# and fails if the placeholder survives. For a release that was missed, run
# `ci/release.sh <tag> --cask-only --publish`.
# Until then the checksum below is intentionally invalid: a loud failure is the
# correct behavior for a security tool, and far better than `sha256 :no_check`,
# which would install an unverified archive.
cask "launchaudit" do
  version "1.3.0"
  sha256 "dace5df9ec74f57a977ccc8004d2789c4b508e899b5b60ff3ef75760186687d5"

  url "https://github.com/shmoopi/LaunchAudit/releases/download/v#{version}/LaunchAudit-v#{version}.zip",
      verified: "github.com/shmoopi/LaunchAudit/"
  name "LaunchAudit"
  desc "Comprehensive macOS persistence auditor"
  homepage "https://github.com/shmoopi/LaunchAudit"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :sonoma"

  app "LaunchAudit.app"

  # The same universal binary is the CLI. Without this stanza `brew install`
  # gave users no `launchaudit` command at all, and the README had to tell
  # people to hand-create a symlink into /usr/local/bin — which also fails on a
  # clean Apple Silicon Mac where that directory is root-owned or absent.
  binary "#{appdir}/LaunchAudit.app/Contents/MacOS/LaunchAudit", target: "launchaudit"

  uninstall launchctl: "net.shmoopi.launchaudit.helper",
            quit:      "net.shmoopi.launchaudit"

  zap trash: [
    "~/Library/Caches/net.shmoopi.launchaudit",
    "~/Library/Preferences/net.shmoopi.launchaudit.plist",
    "~/Library/Saved Application State/net.shmoopi.launchaudit.savedState",
  ]

  caveats <<~EOS
    LaunchAudit can install an optional privileged helper, if you turn it on, to
    read Background Task Management, configuration profiles, root's login-hook
    preferences and other accounts' crontabs. Approve it in
    System Settings → General → Login Items & Extensions.

    Prefer not to install a background item? `sudo launchaudit scan` covers the
    same ground with no helper at all.
  EOS
end
