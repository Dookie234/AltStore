//
//  WireGuardResponder.swift
//  AltStore
//
//  The server half of the WireGuard protocol (https://www.wireguard.com/protocol/), just enough of it to act as a loopback:
//  every IPv4 packet the WireGuard app sends to `deviceAddress` is sent straight back with its addresses swapped.
//

import Foundation
import CryptoKit

struct WireGuardResponder
{
    private static let construction = Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let mac1Label = Array("mac1----".utf8)
    private static let presharedKey = [UInt8](repeating: 0, count: 32)
    
    private static let sessionLifetime: TimeInterval = 300 // WireGuard stops using keys after 3 minutes.
    private static let maximumSessions = 16
    private static let minimumInitiationInterval: TimeInterval = 1
    
    private enum MessageType: UInt8
    {
        case initiation = 1
        case response = 2
        case data = 4
    }
    
    fileprivate struct Session
    {
        let remoteIndex: [UInt8]
        let sendingKey: SymmetricKey
        let receivingKey: SymmetricKey
        let creationDate: Date
        var sendingCounter: UInt64 = 0
    }
    
    // A handshake we started, waiting for the WireGuard app's response.
    fileprivate struct PendingHandshake
    {
        let localIndex: [UInt8]
        let ephemeralKey: Curve25519.KeyAgreement.PrivateKey
        let state: HandshakeState
        let date: Date
    }
    
    private let privateKey: Curve25519.KeyAgreement.PrivateKey
    private let peerKey: Curve25519.KeyAgreement.PublicKey
    private let deviceAddress: [UInt8]
    
    private var sessions: [[UInt8]: Session] = [:] // Keyed by our index.
    private var pendingHandshake: PendingHandshake?
    
    init(privateKey: Data, peerPublicKey: Data, deviceAddress: [UInt8]) throws
    {
        self.privateKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        self.peerKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        self.deviceAddress = deviceAddress
    }
    
    /// Returns the message to send back, if any. Anything malformed or not from our peer is dropped, as WireGuard does.
    mutating func reply(to message: [UInt8], now: Date = Date()) -> [UInt8]?
    {
        guard message.count >= 4, message[1] == 0, message[2] == 0, message[3] == 0 else { return nil }
        
        switch MessageType(rawValue: message[0])
        {
        case .initiation: return try? self.replyToInitiation(message, now: now)
        case .response: return try? self.replyToResponse(message, now: now)
        case .data: return try? self.replyToData(message, now: now)
        case nil: return nil
        }
    }
}

private extension WireGuardResponder
{
    mutating func replyToInitiation(_ message: [UInt8], now: Date) throws -> [UInt8]?
    {
        guard message.count == 148, self.hasValidMAC(message) else { return nil }
        
        let peerIndex = Array(message[4 ..< 8])
        let peerEphemeral = Array(message[8 ..< 40])
        let peerEphemeralKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerEphemeral)
        
        var state = HandshakeState(construction: Self.construction, identifier: Self.identifier, responderKey: self.publicKeyBytes)
        state.mixKey(peerEphemeral)
        state.mixHash(peerEphemeral)
        
        let staticKey = try state.open(Array(message[40 ..< 88]), key: state.mixKeyAndDerive(self.sharedSecret(self.privateKey, peerEphemeralKey)))
        guard staticKey == Array(self.peerKey.rawRepresentation) else { return nil }
        
        _ = try state.open(Array(message[88 ..< 116]), key: state.mixKeyAndDerive(self.sharedSecret(self.privateKey, self.peerKey)))
        
        let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
        let ephemeral = Array(ephemeralKey.publicKey.rawRepresentation)
        state.mixKey(ephemeral)
        state.mixHash(ephemeral)
        state.mixKey(try self.sharedSecret(ephemeralKey, peerEphemeralKey))
        state.mixKey(try self.sharedSecret(ephemeralKey, self.peerKey))
        
        let sealedNothing = try state.seal([], key: state.mixPresharedKey(Self.presharedKey))
        let (receivingKey, sendingKey) = state.transportKeys()
        
        let localIndex = Self.randomIndex()
        self.add(Session(remoteIndex: peerIndex, sendingKey: sendingKey, receivingKey: receivingKey, creationDate: now), index: localIndex, now: now)
        
        return self.addingMACs(to: [MessageType.response.rawValue, 0, 0, 0] + localIndex + peerIndex + ephemeral + sealedNothing)
    }
    
    // The WireGuard app holds on to its keys when AltStore restarts, and would wait 15 seconds before replacing them. Starting a handshake ourselves avoids that.
    mutating func makeInitiation(now: Date) throws -> [UInt8]?
    {
        if let pendingHandshake, abs(now.timeIntervalSince(pendingHandshake.date)) < Self.minimumInitiationInterval { return nil }
        
        let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
        let ephemeral = Array(ephemeralKey.publicKey.rawRepresentation)
        
        var state = HandshakeState(construction: Self.construction, identifier: Self.identifier, responderKey: Array(self.peerKey.rawRepresentation))
        state.mixKey(ephemeral)
        state.mixHash(ephemeral)
        
        let sealedStaticKey = try state.seal(self.publicKeyBytes, key: state.mixKeyAndDerive(self.sharedSecret(ephemeralKey, self.peerKey)))
        let sealedTimestamp = try state.seal(Self.timestamp(for: now), key: state.mixKeyAndDerive(self.sharedSecret(self.privateKey, self.peerKey)))
        
        let localIndex = Self.randomIndex()
        self.pendingHandshake = PendingHandshake(localIndex: localIndex, ephemeralKey: ephemeralKey, state: state, date: now)
        
        return self.addingMACs(to: [MessageType.initiation.rawValue, 0, 0, 0] + localIndex + ephemeral + sealedStaticKey + sealedTimestamp)
    }
    
    mutating func replyToResponse(_ message: [UInt8], now: Date) throws -> [UInt8]?
    {
        guard message.count == 92, self.hasValidMAC(message), let pendingHandshake, Array(message[8 ..< 12]) == pendingHandshake.localIndex else { return nil }
        
        let peerEphemeral = Array(message[12 ..< 44])
        let peerEphemeralKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerEphemeral)
        
        var state = pendingHandshake.state
        state.mixKey(peerEphemeral)
        state.mixHash(peerEphemeral)
        state.mixKey(try self.sharedSecret(pendingHandshake.ephemeralKey, peerEphemeralKey))
        state.mixKey(try self.sharedSecret(self.privateKey, peerEphemeralKey))
        _ = try state.open(Array(message[44 ..< 60]), key: state.mixPresharedKey(Self.presharedKey))
        
        let (sendingKey, receivingKey) = state.transportKeys()
        var session = Session(remoteIndex: Array(message[4 ..< 8]), sendingKey: sendingKey, receivingKey: receivingKey, creationDate: now)
        
        // The app only starts using the new keys once it has received something under them, so send an empty packet.
        let keepalive = try Self.seal([], in: &session)
        
        self.pendingHandshake = nil
        self.add(session, index: pendingHandshake.localIndex, now: now)
        return keepalive
    }
    
    mutating func replyToData(_ message: [UInt8], now: Date) throws -> [UInt8]?
    {
        guard message.count >= 32 else { return nil }
        
        let localIndex = Array(message[4 ..< 8])
        guard var session = self.sessions[localIndex] else { return try self.makeInitiation(now: now) }
        
        // Replayed packets aren't tracked: all anyone could gain is their own packet back.
        let nonce = [0, 0, 0, 0] + message[8 ..< 16]
        var packet = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: nonce + message[16...]), using: session.receivingKey).bytes
        
        // Empty packets are keepalives.
        guard packet.count >= 20, packet[0] >> 4 == 4, Array(packet[16 ..< 20]) == self.deviceAddress else { return nil }
        
        // Swapping the addresses changes neither the IP checksum nor the TCP one.
        let source = Array(packet[12 ..< 16])
        packet.replaceSubrange(12 ..< 16, with: self.deviceAddress)
        packet.replaceSubrange(16 ..< 20, with: source)
        
        let reply = try Self.seal(packet, in: &session)
        self.sessions[localIndex] = session
        return reply
    }
}

private extension WireGuardResponder
{
    var publicKeyBytes: [UInt8] { Array(self.privateKey.publicKey.rawRepresentation) }
    
    mutating func add(_ session: Session, index: [UInt8], now: Date)
    {
        self.sessions = self.sessions.filter { abs(now.timeIntervalSince($0.value.creationDate)) < Self.sessionLifetime }
        
        if self.sessions.count >= Self.maximumSessions, let oldest = self.sessions.min(by: { $0.value.creationDate < $1.value.creationDate })
        {
            self.sessions[oldest.key] = nil
        }
        
        self.sessions[index] = session
    }
    
    func sharedSecret(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKey: Curve25519.KeyAgreement.PublicKey) throws -> [UInt8]
    {
        try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Array($0) }
    }
    
    // Messages end with mac1 and mac2 (16 bytes each). mac2 is only used by servers under load, so it stays zero.
    func hasValidMAC(_ message: [UInt8]) -> Bool
    {
        let macStart = message.count - 32
        let key = BLAKE2s.hash(Self.mac1Label + self.publicKeyBytes)
        return BLAKE2s.hash(Array(message[..<macStart]), key: key, length: 16) == Array(message[macStart ..< macStart + 16])
    }
    
    func addingMACs(to message: [UInt8]) -> [UInt8]
    {
        let key = BLAKE2s.hash(Self.mac1Label + Array(self.peerKey.rawRepresentation))
        return message + BLAKE2s.hash(message, key: key, length: 16) + [UInt8](repeating: 0, count: 16)
    }
    
    static func seal(_ packet: [UInt8], in session: inout Session) throws -> [UInt8]
    {
        let counter = withUnsafeBytes(of: session.sendingCounter.littleEndian) { Array($0) }
        session.sendingCounter += 1
        
        let box = try ChaChaPoly.seal(packet, using: session.sendingKey, nonce: ChaChaPoly.Nonce(data: [0, 0, 0, 0] + counter))
        return [MessageType.data.rawValue, 0, 0, 0] + session.remoteIndex + counter + box.ciphertext + box.tag
    }
    
    static func randomIndex() -> [UInt8]
    {
        (0 ..< 4).map { _ in UInt8.random(in: .min ... .max) }
    }
    
    // TAI64N
    static func timestamp(for date: Date) -> [UInt8]
    {
        let interval = date.timeIntervalSince1970
        let seconds = UInt64(interval) + 0x4000_0000_0000_000a
        let nanoseconds = UInt32((interval - interval.rounded(.down)) * 1_000_000_000)
        return withUnsafeBytes(of: seconds.bigEndian) { Array($0) } + withUnsafeBytes(of: nanoseconds.bigEndian) { Array($0) }
    }
}

private extension Data
{
    var bytes: [UInt8] { Array(self) }
}

/// The Noise handshake's running chaining key and transcript hash.
private struct HandshakeState
{
    private var chainingKey: [UInt8]
    private var transcriptHash: [UInt8]
    
    init(construction: [UInt8], identifier: [UInt8], responderKey: [UInt8])
    {
        self.chainingKey = BLAKE2s.hash(construction)
        self.transcriptHash = BLAKE2s.hash(BLAKE2s.hash(self.chainingKey + identifier) + responderKey)
    }
    
    mutating func mixHash(_ data: [UInt8])
    {
        self.transcriptHash = BLAKE2s.hash(self.transcriptHash + data)
    }
    
    mutating func mixKey(_ input: [UInt8])
    {
        self.chainingKey = self.derive(1, from: input)[0]
    }
    
    mutating func mixKeyAndDerive(_ input: [UInt8]) -> SymmetricKey
    {
        let keys = self.derive(2, from: input)
        self.chainingKey = keys[0]
        return SymmetricKey(data: keys[1])
    }
    
    mutating func mixPresharedKey(_ presharedKey: [UInt8]) -> SymmetricKey
    {
        let keys = self.derive(3, from: presharedKey)
        self.chainingKey = keys[0]
        self.mixHash(keys[1])
        return SymmetricKey(data: keys[2])
    }
    
    /// The key for packets from the handshake's initiator, then the key for packets to it.
    func transportKeys() -> (SymmetricKey, SymmetricKey)
    {
        let keys = self.derive(2, from: [])
        return (SymmetricKey(data: keys[0]), SymmetricKey(data: keys[1]))
    }
    
    mutating func seal(_ plaintext: [UInt8], key: SymmetricKey) throws -> [UInt8]
    {
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 12)), authenticating: self.transcriptHash)
        let sealed = Array(box.ciphertext + box.tag)
        self.mixHash(sealed)
        return sealed
    }
    
    mutating func open(_ sealed: [UInt8], key: SymmetricKey) throws -> [UInt8]
    {
        let box = try ChaChaPoly.SealedBox(combined: [UInt8](repeating: 0, count: 12) + sealed)
        let plaintext = try ChaChaPoly.open(box, using: key, authenticating: self.transcriptHash)
        self.mixHash(sealed)
        return Array(plaintext)
    }
    
    // HKDF
    private func derive(_ count: Int, from input: [UInt8]) -> [[UInt8]]
    {
        let secret = BLAKE2s.hmac(input, key: self.chainingKey)
        var keys: [[UInt8]] = []
        for i in 1 ... count
        {
            keys.append(BLAKE2s.hmac((keys.last ?? []) + [UInt8(i)], key: secret))
        }
        return keys
    }
}

/// BLAKE2s (RFC 7693), which CryptoKit doesn't have. Only used for handshakes.
enum BLAKE2s
{
    private static let blockSize = 64
    
    private static let iv: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]
    
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ]
    
    static func hash(_ data: [UInt8], key: [UInt8] = [], length: Int = 32) -> [UInt8]
    {
        var state = self.iv
        state[0] ^= 0x0101_0000 ^ (UInt32(key.count) << 8) ^ UInt32(length)
        
        // A key is hashed as a block of its own, before the data.
        var input = key.isEmpty ? [] : key + [UInt8](repeating: 0, count: self.blockSize - key.count)
        input += data
        
        let blockCount = max(1, (input.count + self.blockSize - 1) / self.blockSize)
        let byteCount = input.count
        input += [UInt8](repeating: 0, count: blockCount * self.blockSize - byteCount)
        
        for block in 0 ..< blockCount
        {
            let isLast = block == blockCount - 1
            let start = block * self.blockSize
            self.compress(&state, input[start ..< start + self.blockSize], hashedCount: isLast ? byteCount : start + self.blockSize, isLast: isLast)
        }
        
        return Array(state.flatMap { word in withUnsafeBytes(of: word.littleEndian) { Array($0) } }.prefix(length))
    }
    
    static func hmac(_ data: [UInt8], key: [UInt8]) -> [UInt8]
    {
        let paddedKey = key + [UInt8](repeating: 0, count: self.blockSize - key.count)
        return self.hash(paddedKey.map { $0 ^ 0x5c } + self.hash(paddedKey.map { $0 ^ 0x36 } + data))
    }
    
    private static func compress(_ state: inout [UInt32], _ block: ArraySlice<UInt8>, hashedCount: Int, isLast: Bool)
    {
        let words = (0 ..< 16).map { i in
            (0 ..< 4).reduce(UInt32(0)) { $0 | UInt32(block[block.startIndex + i * 4 + $1]) << UInt32($1 * 8) }
        }
        
        var v = state + self.iv
        v[12] ^= UInt32(truncatingIfNeeded: hashedCount)
        v[13] ^= UInt32(truncatingIfNeeded: hashedCount >> 32)
        if isLast { v[14] = ~v[14] }
        
        func rotate(_ value: UInt32, _ count: UInt32) -> UInt32 { value >> count | value << (32 - count) }
        
        func mix(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32)
        {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotate(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotate(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotate(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]
            v[b] = rotate(v[b] ^ v[c], 7)
        }
        
        for s in self.sigma
        {
            mix(0, 4, 8, 12, words[s[0]], words[s[1]])
            mix(1, 5, 9, 13, words[s[2]], words[s[3]])
            mix(2, 6, 10, 14, words[s[4]], words[s[5]])
            mix(3, 7, 11, 15, words[s[6]], words[s[7]])
            mix(0, 5, 10, 15, words[s[8]], words[s[9]])
            mix(1, 6, 11, 12, words[s[10]], words[s[11]])
            mix(2, 7, 8, 13, words[s[12]], words[s[13]])
            mix(3, 4, 9, 14, words[s[14]], words[s[15]])
        }
        
        for i in 0 ..< 8
        {
            state[i] ^= v[i] ^ v[i + 8]
        }
    }
}
