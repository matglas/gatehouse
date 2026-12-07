import Foundation
import Security
import CryptoKit
import LocalAuthentication

// gatehouse-touch — local Touch ID approval helper for gatehouse (macOS).
//
// Security model (see docs/LOCAL-TOUCH.md):
//   * A local-only P-256 key lives in the legacy login Keychain with a
//     trusted-application ACL for this executable. No Secure Enclave, no
//     iCloud/Keychain syncing, no Developer certificate.
//   * Every signature is gated by an explicit LocalAuthentication Touch ID
//     prompt. The key is never printed.
//   * `enroll` writes $GATEHOUSE_STATE/touch.pub (base64 X9.63 uncompressed
//     P-256 point). The server pins that public key and verifies DER ECDSA
//     signatures over SHA-256 of the exact payload bytes.
//
// Run enroll/confirm outside nono. The login Keychain must be unlocked.

let keyTag = Data("sh.gatehouse.touch.key".utf8)
let keyLabel = "gatehouse local touch key"
let stateFileLabel = "gatehouse local touch key"
let defaultServer = "http://localhost:4137"

// MARK: - Errors and output

enum TouchError: Error, CustomStringConvertible {
    case message(String)

    var description: String {
        switch self {
        case .message(let text): return text
        }
    }
}

func fail(_ message: String) -> Never {
    fputs("gatehouse-touch: \(message)\n", stderr)
    exit(1)
}

func info(_ message: String) {
    print(message)
}

func keychainDescription(_ status: OSStatus) -> String {
    return SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
}

/// Turn a Keychain OSStatus into an actionable message. In particular, a locked
/// login Keychain (errSecInteractionNotAllowed) must tell the human exactly how
/// to unlock it rather than looking like a generic failure.
func keychainError(_ status: OSStatus, action: String) -> TouchError {
    switch status {
    case errSecInteractionNotAllowed:
        return .message(
            "the login Keychain is locked or this helper is not trusted for the key (\(status)).\n" +
            "If it is locked, unlock it and retry:\n" +
            "  security unlock-keychain ~/Library/Keychains/login.keychain-db\n" +
            "If the helper was rebuilt, re-enroll the trusted key:\n" +
            "  gatehouse-touch enroll --rotate"
        )
    case errSecAuthFailed, errSecUserCanceled:
        return .message(
            "Keychain access was denied (\(status)) while trying to \(action).\n" +
            "If the helper was rebuilt, the trusted-application ACL may be stale. " +
            "Re-enroll with:\n  gatehouse-touch enroll --rotate"
        )
    default:
        return .message("could not \(action): \(status) (\(keychainDescription(status)))")
    }
}

// MARK: - Keychain helpers

func keychainQuery(returnRef: Bool, returnAttributes: Bool) -> [String: Any] {
    var query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: keyTag,
        kSecAttrSynchronizable as String: false,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    if returnRef { query[kSecReturnRef as String] = true }
    if returnAttributes { query[kSecReturnAttributes as String] = true }
    return query
}

/// Whether a non-synchronized key with our tag exists. Reading attributes does
/// not touch private key material, so `status` can call this without prompting.
func storedKeyAttributes() throws -> [String: Any]? {
    var item: CFTypeRef?
    let status = SecItemCopyMatching(keychainQuery(returnRef: false, returnAttributes: true) as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    if status != errSecSuccess {
        throw keychainError(status, action: "look up the touch key")
    }
    return item as? [String: Any]
}

/// Load the stored private key. When `allowUI` is false we explicitly refuse
/// any Keychain authorization UI, so a stale trusted-app ACL produces a clear
/// error instead of an unexpected system dialog.
func loadPrivateKey(allowUI: Bool) throws -> SecKey? {
    var query = keychainQuery(returnRef: true, returnAttributes: false)
    if !allowUI {
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
    }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    if status != errSecSuccess {
        throw keychainError(status, action: "read the touch key")
    }
    guard let key = item as! SecKey? else {
        throw TouchError.message("the stored Keychain item is not a private key")
    }
    return key
}

func deleteStoredKey() throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: keyTag,
        kSecAttrSynchronizable as String: false,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status != errSecSuccess && status != errSecItemNotFound {
        throw keychainError(status, action: "delete the old touch key")
    }
}

/// Reuse the probe's working sequence: create a temporary P-256 key, build a
/// legacy trusted-application ACL for this executable, then add it to the
/// legacy login Keychain as a non-synchronized item.
func createAndStoreKey() throws -> SecKey {
    var keyError: Unmanaged<CFError>?
    let keyAttrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
    ]
    guard let privateKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &keyError) else {
        if let keyError {
            let detail = keyError.takeRetainedValue() as Error
            throw TouchError.message("could not create a P-256 key: \(detail)")
        }
        throw TouchError.message("could not create a P-256 key")
    }

    var trustedApp: SecTrustedApplication?
    let trustStatus = SecTrustedApplicationCreateFromPath(nil, &trustedApp)
    if trustStatus != errSecSuccess {
        throw TouchError.message(
            "could not create trusted-application ACL: \(trustStatus) (\(keychainDescription(trustStatus)))"
        )
    }
    guard let trustedApp else {
        throw TouchError.message("the trusted-application ACL was empty")
    }

    var access: SecAccess?
    let accessStatus = SecAccessCreate(keyLabel as CFString, [trustedApp] as CFArray, &access)
    if accessStatus != errSecSuccess {
        throw TouchError.message(
            "could not create SecAccess: \(accessStatus) (\(keychainDescription(accessStatus)))"
        )
    }
    guard let access else {
        throw TouchError.message("SecAccess was empty")
    }

    let addQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecValueRef as String: privateKey,
        kSecAttrApplicationTag as String: keyTag,
        kSecAttrLabel as String: keyLabel,
        kSecAttrAccess as String: access,
        kSecAttrSynchronizable as String: false,
    ]
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    if addStatus == errSecDuplicateItem {
        throw TouchError.message(
            "a touch key already exists. Re-run with --rotate to replace it."
        )
    }
    if addStatus != errSecSuccess {
        throw keychainError(addStatus, action: "store the touch key in the login Keychain")
    }
    return privateKey
}

func exportPublicKey(_ key: SecKey) throws -> Data {
    guard let publicKey = SecKeyCopyPublicKey(key) else {
        throw TouchError.message("could not derive the public key")
    }
    var exportError: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data? else {
        if let exportError {
            let detail = exportError.takeRetainedValue() as Error
            throw TouchError.message("could not export the public key: \(detail)")
        }
        throw TouchError.message("could not export the public key")
    }
    // EC public keys export as X9.63 uncompressed points: 0x04 || X || Y.
    guard data.count == 65, data.first == 0x04 else {
        throw TouchError.message("unexpected P-256 public key encoding (\(data.count) bytes)")
    }
    return data
}

func fingerprint(of publicKey: Data) -> String {
    return SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
}

// MARK: - Touch ID

func promptTouchID(reason: String) throws {
    let context = LAContext()
    context.localizedCancelTitle = "Cancel"
    var canError: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canError) else {
        let detail = canError?.localizedDescription ?? "no biometric authentication available"
        throw TouchError.message("Touch ID is not available: \(detail)")
    }

    var finished = false
    var failure: Error?
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
        if !ok {
            failure = error ?? NSError(
                domain: "gatehouse-touch",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Touch ID was not approved"]
            )
        }
        finished = true
    }

    let deadline = Date().addingTimeInterval(90)
    while !finished && Date() < deadline {
        RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.1))
    }
    if !finished {
        throw TouchError.message("Touch ID timed out; nothing was signed")
    }
    if let failure {
        throw TouchError.message("Touch ID was not approved: \(failure.localizedDescription)")
    }
}

// MARK: - State file

func resolveStateDirectory(override: String?) -> URL {
    if let override, !override.isEmpty {
        return URL(fileURLWithPath: (override as NSString).expandingTildeInPath, isDirectory: true)
    }
    if let env = ProcessInfo.processInfo.environment["GATEHOUSE_STATE"], !env.isEmpty {
        return URL(fileURLWithPath: (env as NSString).expandingTildeInPath, isDirectory: true)
    }
    return FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".local", isDirectory: true)
        .appendingPathComponent("state", isDirectory: true)
        .appendingPathComponent("gatehouse", isDirectory: true)
}

struct TouchPub: Codable {
    let v: Int
    let alg: String
    let publicKey: String
    let createdAt: Int64
    let label: String

    enum CodingKeys: String, CodingKey {
        case v, alg, publicKey, createdAt, label
    }
}

func readTouchPub(at url: URL) -> TouchPub? {
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(TouchPub.self, from: data)
}

func writeTouchPub(publicKey: Data, to url: URL) throws {
    let fileManager = FileManager.default
    let directory = url.deletingLastPathComponent()
    do {
        try fileManager.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
    } catch {
        throw TouchError.message("could not create state directory \(directory.path): \(error.localizedDescription)")
    }

    let payload = TouchPub(
        v: 1,
        alg: "ES256",
        publicKey: publicKey.base64EncodedString(),
        createdAt: Int64((Date().timeIntervalSince1970 * 1000).rounded()),
        label: stateFileLabel
    )
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    var data: Data
    do {
        data = try encoder.encode(payload)
        data.append(0x0a)
    } catch {
        throw TouchError.message("could not encode touch.pub: \(error.localizedDescription)")
    }

    do {
        try data.write(to: url, options: [.atomic])
        // The file carries the public key only, but the state root is pinned by
        // the server. Keep it owner-only as documented.
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    } catch {
        throw TouchError.message("could not write \(url.path): \(error.localizedDescription)")
    }
}

// MARK: - HTTP

func parseServer(_ raw: String) throws -> URL {
    guard let components = URLComponents(string: raw),
          let scheme = components.scheme?.lowercased(),
          scheme == "http" || scheme == "https",
          let host = components.host, !host.isEmpty,
          let url = components.url
    else {
        throw TouchError.message("--server must be an http(s) URL, got: \(raw)")
    }
    return url
}

func httpPerform(_ request: URLRequest, timeout: TimeInterval = 20) throws -> (Data, HTTPURLResponse) {
    let semaphore = DispatchSemaphore(value: 0)
    var outcome: Result<(Data, HTTPURLResponse), Error>?
    let task = URLSession.shared.dataTask(with: request) { data, response, error in
        defer { semaphore.signal() }
        if let error {
            outcome = .failure(error)
            return
        }
        guard let http = response as? HTTPURLResponse else {
            outcome = .failure(TouchError.message("the server returned a non-HTTP response"))
            return
        }
        outcome = .success((data ?? Data(), http))
    }
    task.resume()

    if semaphore.wait(timeout: .now() + timeout) == .timedOut {
        task.cancel()
        throw TouchError.message("request to \(request.url?.absoluteString ?? "the server") timed out")
    }
    guard let outcome else {
        throw TouchError.message("request failed without a response")
    }
    return try outcome.get()
}

func describeHTTPFailure(_ data: Data, _ response: HTTPURLResponse, endpoint: String) -> TouchError {
    let body = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    if body.isEmpty {
        return .message("\(endpoint) failed with HTTP \(response.statusCode)")
    }
    return .message("\(endpoint) failed with HTTP \(response.statusCode):\n\(body)")
}

struct TouchStep: Decodable {
    let name: String
    let argv: [String]?
    let cwd: String?
}

struct TouchRisk: Decodable {
    let network: Bool?
    let creds: Bool?
    let shell: Bool?
    let writeOutside: Bool?
    let checkpoints: Int?
}

struct TouchContext: Decodable {
    let token: String?
    let id: String
    let verb: String
    let note: String?
    let fromStep: Int?
    let summary: String?
    let mode: String?
    let runbookSha: String?
    let invocationSha: String?
    let expiresAt: Int64?
    let payload: String
    let steps: [TouchStep]?
    let risk: TouchRisk?
}

func formatTimestamp(_ millis: Int64?) -> String {
    guard let millis else { return "unknown" }
    let date = Date(timeIntervalSince1970: TimeInterval(millis) / 1000)
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return "\(millis) (\(formatter.string(from: date)))"
}

// MARK: - Commands

func commandHelp() -> Never {
    info("""
    gatehouse-touch — local Touch ID approval helper for gatehouse (macOS)

    Usage:
      gatehouse-touch enroll [--state PATH] [--rotate]
      gatehouse-touch status [--state PATH]
      gatehouse-touch confirm --token TOKEN [--server URL]
      gatehouse-touch help

    Commands:
      enroll   Create or reuse the local P-256 Keychain key (Touch ID required
               before writing touch.pub). --rotate replaces an existing key and
               overwrites touch.pub.
      status   Show whether the key exists, its public fingerprint, and the
               touch.pub path. Does not prompt for Touch ID.
      confirm  Fetch a touch context, display exactly what will be approved,
               require Touch ID, sign the payload, and post the proof.

    Options:
      --state PATH   State directory (default: $GATEHOUSE_STATE or
                     ~/.local/state/gatehouse). touch.pub lives there.
      --server URL   gatehouse server (default: \(defaultServer)); http(s) only.
      --rotate       Replace the existing key and touch.pub during enroll.

    Run enroll/confirm outside nono. The private key stays in the legacy login
    Keychain, trusted to this executable. If the Keychain is locked, unlock it:
      security unlock-keychain ~/Library/Keychains/login.keychain-db
    """)
    exit(0)
}

func commandStatus(stateOverride: String?) -> Never {
    let stateDir = resolveStateDirectory(override: stateOverride)
    let pubURL = stateDir.appendingPathComponent("touch.pub")
    let pubFile = readTouchPub(at: pubURL)

    info("gatehouse-touch status")
    info("  keychain tag: sh.gatehouse.touch.key")
    info("  touch.pub: \(pubURL.path) (\(pubFile == nil ? "missing" : "present"))")

    do {
        guard let attributes = try storedKeyAttributes() else {
            info("  key: not found — run `gatehouse-touch enroll`")
            exit(0)
        }
        let label = attributes[kSecAttrLabel as String] as? String ?? keyLabel
        info("  key: present (label: \(label))")

        // Prefer a fingerprint computed from the Keychain item itself, but
        // never trigger Keychain authorization UI from `status`.
        var keyFingerprint: String?
        if let key = try? loadPrivateKey(allowUI: false) {
            if let publicKey = try? exportPublicKey(key) {
                keyFingerprint = fingerprint(of: publicKey)
            }
        }

        let fileFingerprint = pubFile.flatMap { Data(base64Encoded: $0.publicKey) }.map(fingerprint(of:))
        if let keyFingerprint {
            info("  fingerprint: sha256:\(keyFingerprint)")
            if let fileFingerprint, fileFingerprint != keyFingerprint {
                info("  warning: touch.pub does not match the Keychain key; re-run `gatehouse-touch enroll --rotate`")
            }
        } else if let fileFingerprint {
            info("  fingerprint: sha256:\(fileFingerprint) (from touch.pub)")
            info("  warning: the Keychain key could not be read without user interaction; re-run `gatehouse-touch enroll --rotate` if confirmation fails")
        } else {
            info("  fingerprint: unavailable (no readable key and no valid touch.pub)")
        }
    } catch let error as TouchError {
        fail(error.description)
    } catch {
        fail("could not inspect the Keychain: \(error.localizedDescription)")
    }
    exit(0)
}

func commandEnroll(stateOverride: String?, rotate: Bool) -> Never {
    let stateDir = resolveStateDirectory(override: stateOverride)
    let pubURL = stateDir.appendingPathComponent("touch.pub")
    let pubExists = FileManager.default.fileExists(atPath: pubURL.path)

    do {
        let attributes = try storedKeyAttributes()
        let keyExists = attributes != nil

        if rotate {
            if keyExists || pubExists {
                info("Replacing the local touch key (Touch ID required)…")
            } else {
                info("Creating the local touch key (Touch ID required)…")
            }
            try promptTouchID(reason: "Enroll a new gatehouse local Touch ID key")
            try deleteStoredKey()
            let key = try createAndStoreKey()
            let publicKey = try exportPublicKey(key)
            try writeTouchPub(publicKey: publicKey, to: pubURL)
            info("  fingerprint: sha256:\(fingerprint(of: publicKey))")
            info("  touch.pub: \(pubURL.path)")
            info("Enrolled a new key. The server pins this public key.")
            exit(0)
        }

        if keyExists {
            guard let key = try loadPrivateKey(allowUI: false) else {
                fail(
                    "a touch key exists but this helper cannot read it. The trusted-application ACL may be stale.\n" +
                    "Re-enroll with:\n  gatehouse-touch enroll --rotate"
                )
            }
            let publicKey = try exportPublicKey(key)
            let fp = fingerprint(of: publicKey)

            if pubExists {
                info("Already enrolled; keeping the existing key and touch.pub.")
                info("  fingerprint: sha256:\(fp)")
                info("  touch.pub: \(pubURL.path)")
                if let existing = readTouchPub(at: pubURL),
                   let existingKey = Data(base64Encoded: existing.publicKey),
                   fingerprint(of: existingKey) != fp {
                    info("  warning: touch.pub does not match the Keychain key; re-run `gatehouse-touch enroll --rotate`")
                }
                info("Use --rotate to replace the key.")
                exit(0)
            }

            info("The Keychain key already exists; writing the missing touch.pub (Touch ID required)…")
            try promptTouchID(reason: "Write the gatehouse public key for the existing local touch key")
            try writeTouchPub(publicKey: publicKey, to: pubURL)
            info("  fingerprint: sha256:\(fp)")
            info("  touch.pub: \(pubURL.path)")
            exit(0)
        }

        if pubExists {
            fail(
                "touch.pub already exists at \(pubURL.path) but no Keychain key was found.\n" +
                "Re-run with --rotate to create a new key and replace it:\n" +
                "  gatehouse-touch enroll --rotate"
            )
        }

        info("Creating the local touch key (Touch ID required)…")
        try promptTouchID(reason: "Enroll a gatehouse local Touch ID key")
        let key = try createAndStoreKey()
        let publicKey = try exportPublicKey(key)
        try writeTouchPub(publicKey: publicKey, to: pubURL)
        info("  fingerprint: sha256:\(fingerprint(of: publicKey))")
        info("  touch.pub: \(pubURL.path)")
        info("Enrolled. The server pins this public key.")
        exit(0)
    } catch let error as TouchError {
        fail(error.description)
    } catch {
        fail("enrollment failed: \(error.localizedDescription)")
    }
}

func fetchContext(server: URL, token: String) throws -> TouchContext {
    let endpoint = server.appendingPathComponent("touch/context")
    guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else {
        throw TouchError.message("could not build the context URL")
    }
    components.queryItems = [URLQueryItem(name: "token", value: token)]
    guard let url = components.url else {
        throw TouchError.message("could not build the context URL")
    }

    var request = URLRequest(url: url)
    request.httpMethod = "GET"
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.timeoutInterval = 20
    // The loopback touch endpoints need no CSRF token: the signature is proof.
    request.setValue("gatehouse-touch", forHTTPHeaderField: "User-Agent")

    let (data, response) = try httpPerform(request)
    guard (200..<300).contains(response.statusCode) else {
        throw describeHTTPFailure(data, response, endpoint: "GET /touch/context")
    }
    do {
        return try JSONDecoder().decode(TouchContext.self, from: data)
    } catch {
        let body = String(data: data, encoding: .utf8) ?? "<non-UTF-8>"
        throw TouchError.message("could not decode the touch context: \(error.localizedDescription)\n\(body)")
    }
}

/// Render argv unambiguously (JSON array), so an argument containing spaces or
/// quotes cannot make the displayed command look different from what runs.
func formatArgv(_ argv: [String]) -> String {
    if let data = try? JSONEncoder().encode(argv),
       let text = String(data: data, encoding: .utf8) {
        return text
    }
    return argv.joined(separator: " ")
}

func printContext(_ context: TouchContext, server: URL) {
    info("gatehouse touch approval")
    info("  id: \(context.id)")
    info("  verb: \(context.verb)")
    info("  mode: \(context.mode ?? "unknown")")
    info("  fromStep: \(context.fromStep.map(String.init) ?? "unknown")")
    info("  summary: \(context.summary ?? "")")
    if let note = context.note, !note.isEmpty {
        info("  note: \(note)")
    }
    info("  runbookSha: \(context.runbookSha ?? "unknown")")
    info("  invocationSha: \(context.invocationSha ?? "unknown")")
    info("  expiresAt: \(formatTimestamp(context.expiresAt))")
    if let expiresAt = context.expiresAt {
        let remaining = (TimeInterval(expiresAt) / 1000) - Date().timeIntervalSince1970
        if remaining <= 0 {
            info("  expiry: EXPIRED")
        } else {
            info("  expiry: in \(Int(remaining.rounded()))s")
        }
    }

    if let risk = context.risk {
        info("  risk: network=\(risk.network ?? false) creds=\(risk.creds ?? false) shell=\(risk.shell ?? false) writeOutside=\(risk.writeOutside ?? false) checkpoints=\(risk.checkpoints ?? 0)")
    }

    if let steps = context.steps, !steps.isEmpty {
        info("  steps:")
        for (index, step) in steps.enumerated() {
            info("    \(index + 1). \(step.name)")
            if let cwd = step.cwd, !cwd.isEmpty {
                info("       cwd: \(cwd)")
            }
            if let argv = step.argv, !argv.isEmpty {
                info("       argv: \(formatArgv(argv))")
            }
        }
    } else {
        info("  steps: (none)")
    }
    info("  server: \(server.absoluteString)")
}

func postProof(server: URL, token: String, signature: Data) throws -> (Data, HTTPURLResponse) {
    let url = server.appendingPathComponent("touch/proof")
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.setValue("gatehouse-touch", forHTTPHeaderField: "User-Agent")
    request.timeoutInterval = 20

    let body: [String: Any] = [
        "token": token,
        "signature": signature.base64EncodedString(),
    ]
    request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])

    let (data, response) = try httpPerform(request)
    guard (200..<300).contains(response.statusCode) else {
        throw describeHTTPFailure(data, response, endpoint: "POST /touch/proof")
    }
    return (data, response)
}

func commandConfirm(token: String, serverRaw: String) -> Never {
    do {
        let server = try parseServer(serverRaw)

        // Do not sign when no local key exists.
        let key: SecKey
        do {
            guard let stored = try loadPrivateKey(allowUI: false) else {
                fail(
                    "no local touch key was found in the login Keychain.\n" +
                    "Run:\n  gatehouse-touch enroll\n" +
                    "and then retry the confirmation."
                )
            }
            key = stored
        } catch let error as TouchError {
            fail(error.description)
        }

        let context = try fetchContext(server: server, token: token)
        printContext(context, server: server)

        info("")
        info("Approve this exact request with Touch ID to sign it.")
        try promptTouchID(reason: "Approve \(context.verb) for \(context.id)")

        // Sign the exact payload string bytes the server stored.
        let payloadData = Data(context.payload.utf8)
        var signError: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            payloadData as CFData,
            &signError
        ) as Data? else {
            if let signError {
                let detail = signError.takeRetainedValue() as Error
                let nsError = detail as NSError
                if nsError.domain == NSOSStatusErrorDomain,
                   nsError.code == Int(errSecInteractionNotAllowed) {
                    fail(
                        "the login Keychain is locked (\(errSecInteractionNotAllowed)). Unlock it and retry:\n" +
                        "  security unlock-keychain ~/Library/Keychains/login.keychain-db"
                    )
                }
                fail("signing failed: \(detail)")
            }
            fail("signing failed")
        }

        // Catch a format mismatch locally instead of sending a proof the
        // server will reject. The server verifies SHA-256(payload) with
        // ecdsa.VerifyASN1 against the pinned X9.63 public key.
        guard let publicKey = SecKeyCopyPublicKey(key),
              SecKeyVerifySignature(
                publicKey,
                .ecdsaSignatureMessageX962SHA256,
                payloadData as CFData,
                signature as CFData,
                nil
              )
        else {
            fail("internal signature self-check failed; nothing was posted")
        }

        let (data, _) = try postProof(server: server, token: token, signature: signature)

        if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let ok = object["ok"] as? Bool ?? false
            if let error = object["error"] as? String {
                fail("the server rejected the proof: \(error)")
            }
            if !ok {
                let body = String(data: data, encoding: .utf8) ?? "<non-UTF-8>"
                fail("the server did not accept the proof:\n\(body)")
            }
            info("")
            info("proof accepted")
            if let redirect = object["redirect"] as? String {
                let absolute = server.appendingPathComponent(redirect).absoluteString
                info("  redirect: \(redirect)")
                if absolute != redirect {
                    info("  open: \(absolute)")
                }
            }
            if let message = object["message"] as? String, !message.isEmpty {
                info("  \(message)")
            }
            exit(0)
        }

        let body = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        info("")
        info(body.isEmpty ? "proof posted" : "proof posted:\n\(body)")
        exit(0)
    } catch let error as TouchError {
        fail(error.description)
    } catch {
        fail("confirmation failed: \(error.localizedDescription)")
    }
}

// MARK: - Argument parsing

struct ParsedArguments {
    var positionals: [String] = []
    var state: String?
    var server: String?
    var token: String?
    var rotate = false
    var help = false
}

func parseArguments(_ arguments: [String]) throws -> ParsedArguments {
    var parsed = ParsedArguments()
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        switch argument {
        case "--help", "-h":
            parsed.help = true
        case "--rotate":
            parsed.rotate = true
        case "--state":
            index += 1
            guard index < arguments.count else {
                throw TouchError.message("--state requires a path")
            }
            parsed.state = arguments[index]
        case "--server":
            index += 1
            guard index < arguments.count else {
                throw TouchError.message("--server requires a URL")
            }
            parsed.server = arguments[index]
        case "--token":
            index += 1
            guard index < arguments.count else {
                throw TouchError.message("--token requires a value")
            }
            parsed.token = arguments[index]
        default:
            if argument.hasPrefix("-") {
                throw TouchError.message("unknown option: \(argument)")
            }
            parsed.positionals.append(argument)
        }
        index += 1
    }
    return parsed
}

// MARK: - Entry point

let arguments = Array(CommandLine.arguments.dropFirst())
guard let command = arguments.first else {
    commandHelp()
}

if command == "help" || command == "--help" || command == "-h" {
    commandHelp()
}

do {
    let parsed = try parseArguments(Array(arguments.dropFirst()))
    if parsed.help {
        commandHelp()
    }

    switch command {
    case "enroll":
        if !parsed.positionals.isEmpty {
            throw TouchError.message("unexpected argument: \(parsed.positionals[0])")
        }
        commandEnroll(stateOverride: parsed.state, rotate: parsed.rotate)
    case "status":
        if !parsed.positionals.isEmpty {
            throw TouchError.message("unexpected argument: \(parsed.positionals[0])")
        }
        if parsed.rotate {
            throw TouchError.message("--rotate is only valid with enroll")
        }
        commandStatus(stateOverride: parsed.state)
    case "confirm":
        if !parsed.positionals.isEmpty {
            throw TouchError.message("unexpected argument: \(parsed.positionals[0])")
        }
        if parsed.rotate {
            throw TouchError.message("--rotate is only valid with enroll")
        }
        guard let token = parsed.token, !token.isEmpty else {
            throw TouchError.message("confirm requires --token TOKEN")
        }
        commandConfirm(token: token, serverRaw: parsed.server ?? defaultServer)
    default:
        throw TouchError.message("unknown command: \(command)\nRun `gatehouse-touch help`.")
    }
} catch let error as TouchError {
    fail(error.description)
} catch {
    fail(error.localizedDescription)
}
