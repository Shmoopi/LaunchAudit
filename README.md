<p align="center">
  <img src="LaunchAudit/Assets.xcassets/AppIconRounded.imageset/LaunchAudit_Icon-256-rounded.png" width="128" height="128" alt="LaunchAudit Icon">
</p>

<h1 align="center">LaunchAudit</h1>

<p align="center">
  <strong>Comprehensive macOS Persistence Auditor</strong><br>
  Discover the applications, plugins, tasks and extensions registered to run on macOS.<br>
</p>

<p align="center">
  <a href="#features">Features</a> &bull;
  <a href="#screenshots">Screenshots</a> &bull;
  <a href="#installation">Installation</a> &bull;
  <a href="#building-from-source">Building</a> &bull;
  <a href="#usage">Usage</a> &bull;
  <a href="#command-line-interface">CLI</a> &bull;
  <a href="#troubleshooting">Troubleshooting</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#contributing">Contributing</a> &bull;
  <a href="#license">License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-macOS%2014%2B-blue" alt="macOS 14+">
  <img src="https://img.shields.io/badge/swift-5.9-orange" alt="Swift 5.9">
  <img src="https://img.shields.io/badge/xcode-26%2B-blue" alt="Xcode 26+">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License">
</p>

---

## What Is LaunchAudit?

LaunchAudit scans your Mac for **every known persistence mechanism** - software configured to run automatically at boot, login, on a schedule, or in response to system events. 

It verifies code signatures, assesses risk, and presents everything in an interactive dashboard so you can understand exactly what's running (or capable of running) on your system.

Whether you're a security professional auditing endpoints, a sysadmin investigating suspicious behavior, or a power user who wants to know what's auto-launching, LaunchAudit gives you full visibility.

LaunchAudit ships as a single binary that works in two modes:

- **Application mode** — launch with no arguments to open the interactive dashboard
- **CLI mode** — pass any argument to run headless scans from the terminal, perfect for scripts, CI pipelines, and remote auditing over SSH

## Features

### Persistence Categories

LaunchAudit scans every known macOS persistence mechanism:

| Group | Categories |
|-------|-----------|
| **System Services** | Launch Daemons, Launch Agents |
| **Login Items** | Login Items, Background Task Management (macOS 13+), Saved Application State |
| **Scheduled Tasks** | Cron Jobs, Periodic Tasks |
| **Extensions** | Kernel Extensions, System Extensions |
| **Security Plugins** | Authorization Plugins, Directory Services Plugins, PAM Modules |
| **Plugins** | Scripting Additions, Input Methods, Spotlight Importers, QuickLook Generators, Screen Savers, Audio Plugins, Printer Plugins, Dock Tile Plugins, App Extensions, Browser Extensions |
| **Environment** | Dynamic Library Injection, Shell Profiles, Fileless Processes |
| **Configuration** | Configuration Profiles, Privileged Helper Tools, XPC Services |
| **Event-Driven** | Event Monitor Rules, Folder Actions, Automator Workflows |
| **Deprecated/Legacy** | Login/Logout Hooks, Startup Items, RC Scripts, Widgets, Network Scripts |

### Code Signature Verification

- Validates the signature of every discovered executable, and tells *unsigned* apart from *modified after signing*, *revoked*, *untrusted signer*, and *could not be checked*
- Checks notarization without going online. A command-line tool or daemon has nowhere to carry its notarization ticket, so for those the answer can be **not confirmed offline**: signed by a Developer ID, notarization neither proven nor disproven
- Shows a team ID as fact only when Apple issued the certificate; one that is merely claimed is labeled *unverified*
- Extracts developer identity
- Distinguishes Apple-signed system components from third-party software
- Concurrent verification (up to 12 simultaneous checks)

### Risk Analysis

Each item is scored across multiple dimensions:

- **Signing Trust** — unsigned, ad-hoc, third-party signed, Apple signed
- **Mechanism Severity** — kernel extensions and PAM modules rank higher than screen savers
- **Execution Context** — boot-time and always-running items are flagged more aggressively
- **Location Anomalies** — unexpected paths or user-writable directories
- **Temporal Signals** — recently modified items in system directories
- **Content Signals** — suspicious arguments, environment variable injection

Risk levels: **Informational** | **Low** | **Medium** | **High** | **Critical**

### Interactive Dashboard

- Summary cards with total items, critical/high counts, unsigned items, and third-party counts
- Risk distribution donut chart with hover and click interaction
- Category bar chart (top 10)
- Attention needed section highlighting high/critical items
- Scan warnings for anything that could not be examined, and for a scan that was stopped early

### Filtering & Search

- Hide Apple-signed items to focus on third-party software
- Filter by risk level
- Full-text search across item names, labels, paths, and metadata

### Export Reports

- **JSON** — machine-readable, full output
- **CSV** — spreadsheet-compatible export
- **HTML** — self-contained, styled report for sharing

### Command-Line Interface

LaunchAudit includes a full CLI:

- Run scans directly from the terminal with colored, structured output
- Filter by category, group, risk level, signing status, or text search
- Export to JSON, CSV, or HTML from the command line
- Convert previously saved JSON reports to other formats
- Quiet mode for scripting (`key=value` output) and verbose mode for deep inspection
- Live progress display on stderr (safe for piping stdout)
- Respects `NO_COLOR` and pipe detection for clean automation

### Additional Features

- Sidebar navigation grouped by persistence category
- Detail inspector panel with full item metadata
- Reveal in Finder and copy path from context menus
- Keyboard shortcuts (`Cmd+R` scan, `Cmd+Shift+E` export, `Cmd+Shift+H` hide Apple items)
- Welcome screen with first-launch onboarding

## Screenshots

Dashboard:
![Dashboard](screenshots/dashboard.png)

Findings:
![Item List](screenshots/item-list.png)
![Item List 2](screenshots/item-list2.png)

Inspector:
![Inspector](screenshots/inspector.png)
![Inspector 2](screenshots/inspector2.png)

Details:
![Details](screenshots/details.png)

## Installation

### Requirements

- macOS 14.0 (Sonoma) or later
- Xcode 26.0 or later (for building from source)

### Download

Download the latest release from the [Releases](../../releases) page.

### Homebrew

LaunchAudit is available as a Homebrew cask from this repository's tap:

```bash
# Add the tap (one-time)
brew tap shmoopi/launchaudit https://github.com/shmoopi/LaunchAudit.git

# Install — this also puts `launchaudit` on your PATH
brew install --cask launchaudit
```

To upgrade to a new version:

```bash
brew upgrade --cask launchaudit
```


## Usage

### First Launch

1. Open LaunchAudit - a welcome screen explains what the app does and what it reads
2. Click **Begin Audit** to start your first scan, or **Not Now** to look around first
3. The privileged helper is **off unless you turn it on**: tick the checkbox on the welcome screen, use the banner on the dashboard, or choose **Turn On Privileged Helper…** from the LaunchAudit menu. macOS then shows a **"Background Items Added"** notification and asks you to approve the helper in **System Settings → General → Login Items & Extensions**. There is no password prompt.
4. Leaving it off is fine. The scan still runs; whatever needs root (Background Task Management, configuration profiles, login hooks and other accounts' crontabs) is reported as *incomplete*. You can turn the helper on later, remove it again with **Remove Privileged Helper…** in the same menu, or use `sudo launchaudit scan` instead.

### Scanning

- The scan runs in three phases: **Persistence Discovery** → **Signature Verification** → **Risk Analysis**
- Progress appears in the toolbar and can be cancelled at any point (⌘.), so previous results stay readable while a new scan runs
- A cancelled scan is a **partial scan** and is marked as one everywhere, including in exports: what it lists is real, but something missing from it may still be on the Mac
- Typical scans complete in a few seconds

### Navigating Results

- The **Dashboard** gives a high-level overview; the summary cards are clickable and navigate to the matching items
- **All Items** lists everything across all categories; the sidebar lists each category with its count and highest risk
- Selecting a row opens the **Inspector**, which explains what the mechanism is, what normal looks like for it, why this item was flagged, any mitigating factors, and a command you can copy to investigate further
- **⌘F** searches by name, path, label, developer, arguments, team ID, bundle ID, findings and metadata. From the Dashboard it searches every category; inside a category it searches that category and offers to widen to all items
- **⌘1** opens the Dashboard, **⌘2** opens All Items, and **⌥⌘I** shows or hides the Inspector
- The **Filter** menu in the toolbar hides Apple system items, filters by minimum risk, and narrows to unsigned or third-party items. Whenever a filter is active a bar across the top says so, so the numbers on screen are always explainable.

### Exporting

Use `File > Export as JSON/CSV/HTML` or the keyboard shortcut `Cmd+Shift+E` to export scan results.

---

## Command-Line Interface

When invoked with any argument, LaunchAudit runs in headless CLI mode — no window, no GUI, just terminal output.

Installing with Homebrew puts `launchaudit` on your PATH already. If you installed the app by hand, link it yourself:

```bash
# Homebrew users can skip this — the cask installs the `launchaudit` command.
sudo ln -s /Applications/LaunchAudit.app/Contents/MacOS/LaunchAudit \
    /usr/local/bin/launchaudit
```

Running `launchaudit` with no arguments opens the app. Where no window can be shown, such as over SSH, it prints usage and exits with status `1` instead. Pass any command or flag to run headless.

### Commands

| Command | Description |
|---------|-------------|
| `scan` | Scan for persistence mechanisms (default) |
| `categories` | List all persistence categories |
| `groups` | List all category groups |
| `export <file>` | Convert a saved JSON scan result to another format |
| `version` | Show version information |
| `help [command]` | Show help (optionally for a specific command) |

### Quick Start

```bash
# Run a scan (Apple-signed items are hidden by default)
launchaudit scan

# Include Apple-signed items
launchaudit scan --show-apple

# Show only high and critical risk items
launchaudit scan --min-risk high

# Show only items without a valid signature, with full details
launchaudit scan --unsigned-only --verbose

# Export directly to JSON
launchaudit scan --format json -o report.json

# Export to HTML report
launchaudit scan -o report.html

# Quiet mode for scripting
launchaudit scan --quiet
# Output: critical=0 high=2 medium=5 low=12 info=31 total=50 errors=4 skipped=4 root=0 partial=0 unsigned=1 badsig=0 unverified=9
```

### Scan Options

Options take their value as `--option value` or `--option=value`. Use the second form for a value that starts with `-`.

#### Output Options

| Option | Description |
|--------|-------------|
| `--format <fmt>` | Output format: `table`, `json`, `csv`, `html` (default: `table`) |
| `-o, --output <path>` | Write output to a file; `-` means standard output. The format follows the extension (`.json`, `.csv`, `.html`, `.txt`); any other extension needs `--format` |
| `--no-color` | Disable colored output |
| `--no-progress` | Disable the live progress display |
| `--quiet, -q` | Machine-readable summary as `key=value` pairs. With `-o`, the full report still goes to the file |
| `--verbose` | Show full details for every item (signing, timestamps, risk reasons, mitigating factors) |

#### Filter Options

| Option | Description |
|--------|-------------|
| `--show-apple` | Include Apple-signed items (hidden by default) |
| `--hide-apple` | Hide Apple-signed items (this is the default) |
| `--min-risk <level>` | Minimum risk level: `informational`, `low`, `medium`, `high`, `critical` |
| `--unsigned-only` | Show only items without a valid signature: unsigned, modified, revoked or untrusted. Items that could not be checked are not listed |
| `--third-party` | Show only third-party (non-Apple) items |
| `--search, -s <query>` | Filter items by text search across names, labels, and paths |
| `--category <id>` | Restrict scan to a specific category (repeatable) |
| `--group <name>` | Restrict scan to a category group (repeatable) |

#### Automation Options

| Option | Description |
|--------|-------------|
| `--fail-on <level>` | Exit with status `2` when any item is at or above this level, or `3` when part of the scan is missing. See [exit codes](#what-the-exit-codes-mean) |

### Filtering by Category and Group

```bash
# List all available categories and their IDs
launchaudit categories

# List categories within a specific group
launchaudit categories --group "System Services"

# List all category groups
launchaudit groups

# Scan only Launch Daemons and Launch Agents
launchaudit scan --category launchDaemons --category launchAgents

# Scan all categories in the "Security Plugins" group
launchaudit scan --group "Security Plugins"
```

### Export and Format Conversion

```bash
# Save a scan as JSON for later analysis
launchaudit scan --format json -o audit-2026-04-25.json

# Convert a saved JSON scan to an HTML report
launchaudit export audit-2026-04-25.json --format html -o report.html

# Convert to CSV for spreadsheet import
launchaudit export audit-2026-04-25.json -o results.csv

# Pipe JSON directly to jq
launchaudit scan --format json | jq '.items[] | select(.riskLevel == "high")'
```

The output format is auto-detected from the file extension when using `-o`, so `--format` is only needed when writing to stdout or overriding the extension.

`export` accepts the same filter, `--quiet`, `--verbose` and `--fail-on` options as `scan`. It keeps Apple items that are in the saved report unless you pass `--hide-apple`.

Report files are readable only by their owner (mode `0600`), including when an existing file is overwritten. Under `sudo`, the file belongs to the user who ran `sudo`.

### Scripting and Automation

```bash
# Quick health check in a script
result=$(launchaudit scan --quiet)
critical=$(echo "$result" | grep -o 'critical=[0-9]*' | cut -d= -f2)
if [ "$critical" -gt 0 ]; then
  echo "WARNING: $critical critical persistence items found"
  exit 1
fi

# Pipe-safe — progress goes to stderr, data goes to stdout
launchaudit scan --format csv > items.csv

# Disable color for log files
launchaudit scan --no-color > audit.log 2>&1
```

---


## Administrator Access

LaunchAudit does not modify what it scans. Most locations are readable by any account, but four sources need root:

- The Background Task Management database
- Configuration profiles
- Root's login-window preferences, where login and logout hooks are set
- Crontabs of other accounts, root's included

A few individual files, such as a launch daemon whose installer made its plist readable by root only, need root as well.

There are two ways to grant it:

- **Helper:** approve the LaunchAudit helper in System Settings → General → Login Items & Extensions. It runs as root, reads exactly the four sources above, accepts connections only from LaunchAudit signed by the same team, and exits when idle after a scan.
- **`sudo`:** run `sudo launchaudit scan`. No background item is involved, and the individual root-only files are covered too.

**What approving the helper means for other software.** The command-line tool uses the helper as well, so once it is approved, any program running on this Mac can start `launchaudit` and obtain those four read-only listings without a password. Crontabs and profiles can contain sensitive values. If that matters to you, leave the helper off and use `sudo`.

**Updating.** The helper is part of the app, so it has to be updated together with it: replace the whole app rather than files inside it. If scans report helper errors after an update, turn LaunchAudit off and on again in Login Items & Extensions.

### Full Disk Access

Browser extensions live in folders that macOS privacy protection keeps even from root. Without **Full Disk Access**, extensions of Safari, Chrome, Firefox, Edge and other browsers may not be covered, and the report says so. Grant it in System Settings → Privacy & Security → Full Disk Access, to LaunchAudit for the app or to your terminal for the command line, then scan again. Neither the helper nor `sudo` replaces it.

Either way the scan still runs without privileges - it simply covers less. Anything that could not be inspected is reported explicitly under **Scan Coverage** in the GUI, in the `Coverage` block of terminal output, and in the header of an exported HTML report. A category that could not be read is never presented as a category that found nothing.

---


### Is it safe to run?

Administrator access is optional; see [Administrator Access](#administrator-access) for what it adds.

- **Releases are signed with a Developer ID, notarized by Apple, and stapled**, Gatekeeper opens them without a warning and without a right-click workaround.
- **It never modifies system state.** The tool only reads. There is no code path that deletes, moves, disables or rewrites anything it scans. It writes the reports you ask for and its own preferences.
- **It makes no network requests.** No telemetry, no analytics, no update check.
- **The privileged helper is minimal and optional.** It reads exactly four things (the Background Task Management database, configuration profiles, root's login-hook preferences, and crontabs), changes nothing, and exits when idle after a scan. Any local program can obtain those listings by running `launchaudit` once the helper is approved. If you would rather not install a background item, `sudo launchaudit scan` launches with privileges and doesn't require a helper.

Verify a download before running it:

```bash
# Signature and team identity
codesign -dv --verbose=4 /Applications/LaunchAudit.app

# Notarization and Gatekeeper acceptance
spctl --assess --type execute -vv /Applications/LaunchAudit.app
stapler validate /Applications/LaunchAudit.app

# Checksum against the published .sha256 from the release
shasum -a 256 LaunchAudit-v*.zip
```

## Using LaunchAudit in CI

Run LaunchAudit on a build machine, a self-hosted runner, or any Mac you manage, and have the job **fail automatically** when something risky is configured to launch. This is the main way teams use the CLI:

```bash
sudo launchaudit scan --fail-on high --quiet
```

It scans the machine, prints a single summary line, and **exits non-zero if anything scored High or Critical**. Drop it into any CI job and the job turns red when a new persistence item shows up.

| Flag | What it does |
|------|--------------|
| `--fail-on <level>` | Sets the threshold that fails the job: `informational`, `low`, `medium`, `high`, or `critical` |
| `--quiet` | Prints one machine-readable line instead of a full report |
| `sudo` | Lets the scan read root-only locations. Without it, some categories are incomplete |

### What the exit codes mean

| Exit code | Meaning | What to do |
|-----------|---------|------------|
| `0` | Clean — nothing reached your threshold | Nothing. The job passes. |
| `1` | A usage or file error, e.g. a typo'd flag | Check the command; the error is on stderr |
| `2` | **Findings** at or above your threshold | Investigate the items — this is the signal you asked for |
| `3` | **The scan was blind** — nothing reached your threshold, but a category lacked privileges, timed out, or could not be read | Read the errors in a full report; add `sudo` if privileges were missing |
| `130` | **Interrupted** with Ctrl-C. What was found so far is still reported, marked as a partial scan | Run it again; a stopped gate proves nothing |

Things worth noting:

- **Exit `2` wins over `3`.** If the scan found something *and* wasn't complete, you get `2`.
- **Exit codes `2` and `3` only happen when you pass `--fail-on`.** Without it, a scan that finishes is always `0`.
- **One malformed file is not blindness.** A broken plist is listed as an error, but launchd cannot load it either, so it does not cause exit `3`.
- **Privacy protection counts as blindness.** On a Mac with browsers installed, grant the terminal or runner [Full Disk Access](#full-disk-access), or limit the scan with `--category`, or every run without findings ends in `3`.
- **Exporting a partial report with `--fail-on`** gives `3` unless it already contains a finding.
- **Display filters do not affect the gate.** `--fail-on` judges every item in the categories you selected with `--category` and `--group`. `--min-risk`, `--search`, `--unsigned-only` and `--third-party` only change what is shown. Apple's own software counts only with `--show-apple`, except that High and Critical items always count.

### Reading the summary line

`--quiet` prints exactly one line:

```
critical=0 high=2 medium=9 low=41 info=6 total=58 errors=1 skipped=1 root=1 partial=0 unsigned=1 badsig=0 unverified=12
```

| Field | Meaning |
|-------|---------|
| `critical`, `high`, `medium`, `low`, `info` | Item counts per risk level |
| `total` | Items reported after filters |
| `errors` | Problems met while scanning, including malformed files |
| `skipped` | Categories not fully scanned: no privileges, a timeout, or a failed read |
| `root` | `1` if the scan ran with root, `0` if not |
| `partial` | `1` if the scan was stopped before it finished |
| `unsigned` | Items with no signature |
| `badsig` | Items whose signature is modified, revoked or untrusted |
| `unverified` | Items with nothing to verify, or whose signature could not be checked. Not counted as unsigned |

New fields are added at the end of the line; read them by name.

`skipped`, `partial` and `root` are the coverage signal. A line reading `critical=0 high=0 … skipped=4 root=0` is **not** a clean machine — it is a scan that never looked at four categories.

### A complete example

On a self-hosted macOS runner:

```yaml
name: Persistence Audit

on:
  schedule:
    - cron: "0 7 * * 1"   # Monday mornings
  workflow_dispatch:

jobs:
  audit:
    runs-on: [self-hosted, macOS]
    steps:
      - name: Scan for persistence
        run: sudo launchaudit scan --fail-on high --quiet

      - name: Save a full report
        if: always()        # keep the report even when the gate fails
        run: sudo launchaudit scan --format html -o report.html

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: launchaudit-report
          path: report.html
```

The report is written with mode `0600` and handed to the user who ran `sudo`, so the upload step can read it without a `chown`.

`sudo` in CI needs a passwordless sudoers entry for the runner user, or run the job as root.

### Machine-readable output

For dashboards, diffing, or shipping to a SIEM, use `--format json`:

```bash
# Every high-or-worse finding, as JSON objects
launchaudit scan --format json | jq '.items[] | select(.riskLevel == "high")'

# Just the names and paths
launchaudit scan --format json | jq -r '.items[] | "\(.riskLevel)\t\(.name)\t\(.configPath)"'
```

Report Generation:

| Field | Why it matters |
|-------|----------------|
| `schemaVersion`, `toolVersion` | What produced the report, and which format it follows (currently `3`; older reports still load) |
| `ranAsRoot` | Whether the scan had full privileges |
| `scannedCategories` | Which categories were covered |
| `isPartial` | `true` when the scan was stopped early |
| `errors[].lostCoverage` | `true` when something went unexamined, `false` for one malformed file |
| `appliedFilters` | Any filters used |
| `signingInfo.status` (per item) | `valid`, `adHoc`, `unsigned`, `invalid`, `revoked`, `untrusted`, or why there is no verdict: `unreadable`, `notRegularFile`, `timedOut`, `notFound` |
| `signingInfo.notarization` (per item) | `notarized`, `notNotarized`, `unknownOffline`, `appStore` or `notApplicable` |
| `signingInfo.claimedTeamIdentifier` (per item) | A team ID the signature claims but does not prove |
| `stableID` (per item) | A content-based ID that stays the same across scans so two reports can be compared |

Save a report today and diff it next week to see what changed:

```bash
launchaudit scan --format json -o baseline.json
# ...later...
launchaudit scan --format json -o today.json
diff <(jq -S '[.items[].stableID] | sort' baseline.json) \
     <(jq -S '[.items[].stableID] | sort' today.json)
```

### Tips

- **Progress goes to stderr, data to stdout**, so `launchaudit scan --format csv > items.csv` is safe to pipe.
- **Color turns itself off** when output isn't a terminal. `NO_COLOR=1` forces it off; `FORCE_COLOR=1` forces it on for log viewers that render ANSI.
- **Scope the scan to go faster.** `--category launchdaemons --category launchagents` only runs those scanners rather than all checks.

---

## Troubleshooting

**`brew install --cask launchaudit` fails with a checksum mismatch.**
The cask is updated when a release is published. If you see a placeholder hash, no release has been published yet — download from the Releases page instead.

**The app says a category "could not be fully scanned".**
The tool could not look at all of it; the message says why. For missing privileges, approve the helper in System Settings → General → Login Items & Extensions or run `sudo launchaudit scan`. For browser extensions, grant [Full Disk Access](#full-disk-access).

**"Not allowed to query System Events" or "timed out waiting for permission".**
In the first case macOS denied Automation access; in the second its prompt was still waiting for an answer. Grant access in System Settings → Privacy & Security → Automation, or ignore it: Background Task Management is the authoritative source for login items, and the CLI skips this check entirely.

**The helper never appears in System Settings.**
Helper registration requires the app to be signed and notarized. A locally built, unsigned copy cannot register one, and its helper will refuse connections by design. Use `sudo launchaudit scan` with local builds.

**Everything shows as "Not verified".**
That is a third state, distinct from unsigned: the signature could not be checked. It usually means there is no code to check (a shell profile, a configuration file), or that the file is missing or unreadable at your privilege level.

**A tool from a known developer shows "notarization not confirmed offline".**
Normal for standalone executables such as daemons and command-line tools: they cannot carry their notarization ticket, and LaunchAudit does not go online to ask. To ask Apple's servers yourself, run `codesign -vvvv -R="notarized" --check-notarization <path>`.

---

## Uninstalling

```bash
brew uninstall --zap --cask launchaudit
```

If you installed by hand, remove the app and the helper registration:

```bash
sudo launchctl bootout system/net.shmoopi.launchaudit.helper 2>/dev/null
rm -rf /Applications/LaunchAudit.app
rm -rf ~/Library/Caches/net.shmoopi.launchaudit \
       ~/Library/Preferences/net.shmoopi.launchaudit.plist
```

---

## Building from Source

LaunchAudit uses [XcodeGen](https://github.com/yonaskolb/XcodeGen) to generate the Xcode project from `project.yml`.

```bash
# 1. Install XcodeGen if you don't have it
brew install xcodegen

# 2. Clone the repository
git clone https://github.com/Shmoopi/LaunchAudit.git
cd LaunchAudit

# 3. Generate the Xcode project (repeat whenever files are added or project.yml changes)
xcodegen generate

# 4. Open in Xcode
open LaunchAudit.xcodeproj

# 5. Build and run (Cmd+R)
```

### Local CI

Builds, tests and releases run on a Mac with the scripts in `ci/`, not on GitHub
Actions. The workflows in `.github/workflows/` no longer start on a push or a tag;
they remain only as a way to run the same steps on a GitHub runner by hand.

```bash
# Build and test the working tree the way a fresh clone would see it
ci/build.sh

# Build and test the last commit only
ci/build.sh --head
```

Both stage the sources under `build/ci/` and generate the project there, so ignored
local files take no part and `LaunchAudit.xcodeproj` in your checkout is not rewritten.

To run the same check automatically before every push, turn on the tracked
`pre-push` hook once per clone:

```bash
git config core.hooksPath ci/hooks
```

It builds and tests each commit being pushed to a branch and stops the push if that
fails. Tag pushes are not tested, and `git push --no-verify` skips the check once.

Cutting a release needs a Developer ID Application certificate in your keychain and
a notarization profile, stored once:

```bash
xcrun notarytool store-credentials launchaudit-notary --apple-id <apple id> --team-id <team id>
```

Then:

```bash
git tag v1.2.3

# Test, sign, notarize and package into build/release/. Nothing is published.
ci/release.sh v1.2.3

# The same, then push the tag, create the GitHub release and update the Homebrew cask
ci/release.sh v1.2.3 --publish
```

The release is built from the tag, not from the working tree, and the script stops if
the tag disagrees with `MARKETING_VERSION` in `project.yml`. `--skip-notarize` gives a
signed dry run, and `--cask-only` resyncs `Casks/launchaudit.rb` to a release that is
already published. `ci/release.sh --help` lists everything.

### Command-Line Build

Run `xcodegen generate` first, here and before running the tests.

```bash
xcodebuild -project LaunchAudit.xcodeproj \
  -scheme LaunchAudit \
  -configuration Release \
  -derivedDataPath build/ \
  build
```

### Running Tests

```bash
xcodebuild test \
  -project LaunchAudit.xcodeproj \
  -scheme LaunchAudit \
  -configuration Debug
```

---

## Architecture

```
LaunchAudit/
├── LaunchAudit/                 # Main app target
│   ├── App/
│   │   ├── Entry.swift          # @main — routes to GUI or CLI based on arguments
│   │   ├── LaunchAuditApp.swift # SwiftUI App (GUI mode)
│   │   └── ContentView.swift
│   ├── CLI/
│   │   ├── CLI.swift            # Argument parser, command dispatch, scan runner
│   │   ├── OutputWriter.swift   # Report files: permissions, ownership, stdout
│   │   └── Terminal.swift       # ANSI formatting, structured output, help text
│   ├── Views/                   # Dashboard, Sidebar, ItemList, Detail, Export, Welcome
│   ├── ViewModels/              # ScanViewModel
│   └── Assets.xcassets/         # App icon and asset catalog
│
├── LaunchAuditKit/              # Core framework (scanner logic, shared by GUI + CLI)
│   ├── Models/                  # PersistenceItem, PersistenceCategory, RiskLevel, etc.
│   ├── Scanners/                # Individual PersistenceScanner implementations
│   ├── Analysis/                # Risk scoring, signature verification, launchd state
│   ├── Coordination/            # ScanCoordinator, PrivilegeBroker, HelperProtocol
│   ├── Utilities/               # PlistParser, PathUtilities, ProcessRunner, SafeRead
│   └── Export/                  # JSON, CSV, HTML exporters
│
├── LaunchAuditHelper/           # Privileged helper tool (XPC)
│   ├── main.swift
│   ├── HelperDelegate.swift
│   └── Info.plist
│
├── LaunchAuditTests/            # Unit tests
│   ├── AnalysisTests/
│   ├── CLITests/
│   ├── CoordinationTests/
│   ├── ExportTests/
│   ├── ScannerTests/
│   └── UtilityTests/
│
├── Casks/
│   └── launchaudit.rb           # Homebrew cask formula
├── project.yml                  # XcodeGen project specification
└── README.md
```

## Contributing

Contributions are welcome! Please read the guidelines below before submitting.

### How to Contribute

1. **Fork** the repository
2. **Create a branch** for your feature or fix (`git checkout -b feature/my-feature`)
3. **Make your changes** and add tests where appropriate
4. **Run the test suite** to verify nothing is broken
5. **Submit a pull request** using the PR template

### Development Setup

```bash
# Install dependencies
brew install xcodegen swiftlint

# Generate project and open
xcodegen generate && open LaunchAudit.xcodeproj
```

### Adding a New Scanner

1. Create a new file in `LaunchAuditKit/Scanners/`
2. Implement the `PersistenceScanner` protocol
3. Add a case to `PersistenceCategory`
4. Register the scanner in `ScanCoordinator.defaultScanners()`
5. Add unit tests in `LaunchAuditTests/ScannerTests/`

### Code Style

- Swift 5.9 with strict concurrency
- No third-party dependencies
- All models must be `Sendable`

### Reporting Issues

- Use the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.md) template for bugs
- Use the [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md) template for ideas
- Use the [New Scanner](.github/ISSUE_TEMPLATE/new_scanner.md) template to suggest persistence mechanisms we don't cover yet

## License

LaunchAudit is released under the [MIT License](LICENSE).

```
Copyright (c) 2026 Shmoopi LLC
```
