import Foundation

/// What the privileged helper is and does, said once.
///
/// The welcome sheet and the banner used to describe it separately and disagreed:
/// one still promised that the helper "only runs while LaunchAudit is open". Consent
/// given to an inaccurate description is not consent, so there is one description.
enum HelperWording {
    /// Exactly what `LaunchAuditHelperProtocol` can read. Change them together.
    static let reads = [
        "The Background Task Management database",
        "Configuration profiles",
        "Root’s login-hook preferences",
        "Other users’ crontabs",
    ]

    static let readsSentence = "the Background Task Management database, configuration profiles, "
        + "root’s login-hook preferences, and other users’ crontabs"

    static let behavior = "The helper runs as root, reads only those four things, never changes "
        + "anything, and quits 30 seconds after it is last used. macOS may start it again on "
        + "demand, whether or not LaunchAudit is open."

    static let approval = "macOS asks you to approve it in System Settings → General → "
        + "Login Items & Extensions. There is no password prompt."

    /// Markdown.
    static let alternative = "Prefer not to? `sudo launchaudit scan` in Terminal covers the same "
        + "ground with no background item at all."
}
