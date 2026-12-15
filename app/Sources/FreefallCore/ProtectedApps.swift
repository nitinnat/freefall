import Foundation

/// Apps where typed text runs as code: terminals, script runners and code
/// editors with a built-in terminal. Text on screen can talk a model into
/// typing a command, so Freefall refuses to open these or send them input
/// unless the user allows it (Settings > Safety). Enforced in the app, where
/// the receiving process is known; the brain cannot turn it off.
public enum ProtectedApps {
    public static let refusal = "protected_app: Freefall does not open or type into terminals, script editors or "
        + "code editors. The user can allow it in Settings > Safety"

    static let bundleIDs: Set<String> = [
        "com.apple.terminal", "com.googlecode.iterm2", "dev.warp.warp-stable", "net.kovidgoyal.kitty",
        "org.alacritty", "io.alacritty", "com.github.wez.wezterm", "com.mitchellh.ghostty", "co.zeit.hyper",
        "org.tabby", "com.raphaelamorim.rio",
        "com.apple.scripteditor2", "com.apple.automator", "com.apple.shortcuts",
        "com.microsoft.vscode", "com.microsoft.vscodeinsiders", "com.vscodium", "com.todesktop.230313mzl4w4u92",
        "com.exafunction.windsurf", "dev.zed.zed", "com.apple.dt.xcode", "com.sublimetext.4", "com.panic.nova",
        "com.google.android.studio",
    ]
    static let prefixes = ["com.jetbrains."]

    public static func contains(bundleID: String?) -> Bool {
        guard let id = bundleID?.lowercased() else { return false }
        return bundleIDs.contains(id) || prefixes.contains { id.hasPrefix($0) }
    }
}
