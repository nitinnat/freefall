import CryptoKit
import Foundation

/// The session handshake (src/freefall/server/auth.py). Loopback is not a
/// trust boundary: any program on this Mac can listen on the brain port. The
/// app proves it holds the session token in `session.create` and sends no
/// frame until `session.created` carries the brain's proof for the same nonce.
public enum BrainAuth {
    public static let tokenEnv = "FREEFALL_SESSION_TOKEN"
    public static let minTokenChars = 32

    public static func randomHex(bytes: Int = 32) -> String {
        var g = SystemRandomNumberGenerator()
        return (0..<bytes).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &g)) }.joined()
    }

    public static func proof(token: String, role: String, port: Int, nonce: String) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data("freefall-\(role)-v1:\(port):\(nonce)".utf8),
                                                  using: SymmetricKey(data: Data(token.utf8)))
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    public static func matches(_ presented: String?, token: String, role: String, port: Int, nonce: String) -> Bool {
        guard let presented else { return false }
        let expected = Array(proof(token: token, role: role, port: port, nonce: nonce).utf8), got = Array(presented.utf8)
        guard expected.count == got.count else { return false }
        return zip(expected, got).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    /// The port in the proofs: the one in the brain URL, as the brain listens on it.
    public static func port(of url: URL) -> Int { url.port ?? (url.scheme?.lowercased() == "wss" ? 443 : 80) }

    /// The token of a brain this app did not start: FREEFALL_SESSION_TOKEN,
    /// else ~/.freefall/session-token when only this user can read or write it.
    public static func sharedToken(environment: [String: String] = ProcessInfo.processInfo.environment,
                                   home: String = NSHomeDirectory(), fm: FileManager = .default,
                                   me: UInt32 = getuid()) -> String? {
        if let t = environment[tokenEnv], t.count >= minTokenChars { return t }
        let path = home + "/.freefall/session-token"
        guard let a = try? fm.attributesOfItem(atPath: path),
              (a[.ownerAccountID] as? NSNumber)?.uint32Value == me,
              let mode = (a[.posixPermissions] as? NSNumber)?.uint16Value, mode & 0o077 == 0,
              let text = try? String(contentsOfFile: path, encoding: .ascii) else { return nil }
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.count >= minTokenChars ? t : nil
    }
}

public struct SessionAuth: Codable, Equatable, Sendable {
    public var nonce: String
    public var proof: String
    public init(token: String, port: Int, nonce: String = BrainAuth.randomHex()) {
        self.nonce = nonce
        self.proof = BrainAuth.proof(token: token, role: "client", port: port, nonce: nonce)
    }
}
