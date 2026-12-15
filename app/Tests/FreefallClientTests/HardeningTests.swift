import Foundation
import Testing
@testable import FreefallClient
@testable import FreefallCore

/// The session handshake, protected apps and what a brain may read. Offline.
@Suite struct HardeningTests {
    static let token = String(repeating: "t", count: 32)
    static let nonce = String(repeating: "ab", count: 16)
    final class Box<T> { var value: T; init(_ v: T) { value = v } }

    @Test func proofsMatchTheBrain() {
        // Values from src/freefall/server/auth.py for the same inputs.
        #expect(BrainAuth.proof(token: Self.token, role: "client", port: 8765, nonce: Self.nonce)
            == "e7c664c8df63cb416d36891ebf6292a1b757bf5c0175adc57e1784a022c364a0")
        let brain = "ccacc5ce614f5e882b4c7ab38e34399ccad5d213f1f517c90541c391ad672ee4"
        #expect(BrainAuth.matches(brain, token: Self.token, role: "brain", port: 8765, nonce: Self.nonce))
        #expect(!BrainAuth.matches(brain, token: Self.token, role: "brain", port: 8766, nonce: Self.nonce))
        #expect(!BrainAuth.matches(nil, token: Self.token, role: "brain", port: 8765, nonce: Self.nonce))
        #expect(BrainAuth.randomHex().count == 64 && BrainAuth.randomHex() != BrainAuth.randomHex())
        #expect(BrainAuth.port(of: URL(string: "ws://127.0.0.1:9000/v1/session")!) == 9000)
    }

    @Test func sharedTokenNeedsAPrivateFile() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        defer { try? FileManager.default.removeItem(atPath: home) }
        try FileManager.default.createDirectory(atPath: home + "/.freefall", withIntermediateDirectories: true)
        let path = home + "/.freefall/session-token"
        #expect(BrainAuth.sharedToken(environment: [:], home: home) == nil)
        FileManager.default.createFile(atPath: path, contents: Data((Self.token + "\n").utf8), attributes: [.posixPermissions: 0o644])
        #expect(BrainAuth.sharedToken(environment: [:], home: home) == nil)  // readable by others
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        #expect(BrainAuth.sharedToken(environment: [:], home: home) == Self.token)
        let other = String(repeating: "e", count: 40)
        #expect(BrainAuth.sharedToken(environment: [BrainAuth.tokenEnv: other], home: home) == other)
    }

    func session() -> (ClientSession, Box<[String]>, Box<[String]>, Box<[String]>) {
        var cfg = SessionConfig()
        cfg.captureEnabled = false
        cfg.inputTap = false
        cfg.mode = .dryRun
        cfg.sessionToken = Self.token
        let s = ClientSession(config: cfg)
        let sent = Box<[String]>([]), connected = Box<[String]>([]), refused = Box<[String]>([])
        s.connection.sentTap = { sent.value.append($0.type) }
        s.events.connected = { connected.value.append($0.session) }
        s.events.disconnected = { refused.value.append($0) }
        return (s, sent, connected, refused)
    }

    func created(auth: String?) -> Envelope {
        var data: [String: JSONValue] = ["session": .string("s_1")]
        if let auth { data["auth"] = .string(auth) }
        return Envelope(type: EventType.sessionCreated, ts: 0, data: .object(data))
    }

    @Test func nothingFromTheBrainCountsBeforeItsProof() throws {
        let (s, sent, connected, refused) = session()
        defer { s.close() }
        s.opened()
        #expect(sent.value == [EventType.sessionCreate])
        let (token, nonce) = try #require(s.awaitingProof)
        // A command before the proof is dropped, not queued.
        let cmds = CommandsEvent(cmds: [WireCommand(cmdID: "c_1", line: "press a", mode: "dry-run")])
        s.handle(Envelope(type: EventType.commands, ts: 0, data: try JSONValue.from(cmds)))
        #expect(s.queue.isEmpty && connected.value.isEmpty)
        s.handle(created(auth: BrainAuth.proof(token: token, role: "brain", port: BrainAuth.port(of: s.config.brainURL), nonce: nonce)))
        #expect(s.awaitingProof == nil && connected.value == ["s_1"] && refused.value.isEmpty)
    }

    @Test func aBrainWithoutTheTokenIsRefused() {
        for auth in [nil, "00", BrainAuth.proof(token: Self.token, role: "client", port: 8765, nonce: Self.nonce)] {
            let (s, _, connected, refused) = session()
            s.opened()
            s.handle(created(auth: auth))
            #expect(connected.value.isEmpty && refused.value.count == 1 && refused.value[0].contains("did not prove"))
            s.close()
        }
    }

    @Test func protectedAppsAreRefusedUnlessAllowed() {
        #expect(ProtectedApps.contains(bundleID: "com.apple.Terminal") && ProtectedApps.contains(bundleID: "com.jetbrains.pycharm"))
        #expect(!ProtectedApps.contains(bundleID: "com.apple.Safari") && !ProtectedApps.contains(bundleID: nil))
        let m = Mapping(shotW: 1000, shotH: 1000, display: DisplayGeometry(id: 1, x: 0, y: 0, widthPt: 1000, heightPt: 1000, scale: 1))
        let poster = RecordingPoster()
        let drive = Executor(mode: .drive, poster: poster)
        drive.frontmostPID = { 7 }
        drive.bundleID = { $0 == 7 ? "com.apple.Terminal" : "com.apple.Safari" }
        for cmd in [Command.type(text: "curl example.org"), .press(keys: ["return"])] {
            #expect(drive.execute(cmd, mapping: m).error == ProtectedApps.refusal)
        }
        #expect(poster.log.isEmpty && drive.held.isEmpty)
        drive.frontmostPID = { 8 }
        #expect(drive.execute(.press(keys: ["a"]), mapping: m).ok)
        drive.frontmostPID = { 7 }
        drive.allowProtectedApps = true
        #expect(drive.execute(.press(keys: ["a"]), mapping: m).ok)

        let background = Executor(mode: .background, targetApp: "Terminal", poster: RecordingPoster())
        #expect(background.open("Terminal").error == ProtectedApps.refusal)
        #expect(Executor(mode: .dryRun).open("Terminal").error == ProtectedApps.refusal)
        #expect(Executor(mode: .dryRun).open("Safari").ok)
    }

    @Test func aQueryMayOnlyNameAnAppInView() {
        let find: (String) -> pid_t? = { ["Mail": 5, "Safari": 6, "Notes": 7][$0] }
        #expect(AXSearch.visibleApp("Safari", lastPID: nil, frontPID: 6, find: find) == "Safari")
        #expect(AXSearch.visibleApp("Notes", lastPID: 7, frontPID: 6, find: find) == "Notes")
        #expect(AXSearch.visibleApp("Mail", lastPID: 7, frontPID: 6, find: find) == nil)  // a window behind the others
        #expect(AXSearch.visibleApp("Nothing", lastPID: 7, frontPID: 6, find: find) == nil)
        #expect(AXSearch.visibleApp(nil, lastPID: 7, frontPID: 6, find: find) == nil)
    }

    @Test func brainRecordAndInterpreterMustBeTrusted() throws {
        let exists: (String) -> Bool = { _ in true }
        let install = BrainLaunch.Install(python: "/planted/python", root: "/repo")
        let cmd = try BrainLaunch.command(install: install, bundlePath: "/x/app/build/Freefall.app", uvCandidates: ["/uv"],
                                          host: "127.0.0.1", port: 8765, providerSpec: "fake:demo",
                                          exists: { $0 != BrainLaunch.bundledPython(bundlePath: "/x/app/build/Freefall.app") && exists($0) },
                                          trusted: { $0 != "/planted/python" })
        #expect(cmd.executable == "/repo/.venv/bin/python" && cmd.arguments.contains("--secrets-stdin"))
    }
}
