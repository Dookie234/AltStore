//
//  WireGuardLoopback.swift
//  AltStore
//
//  Lets the WireGuard app stand in for LocalDevVPN.
//

import Foundation
import AltStoreCore

/// Answers the WireGuard app's "Loopback" tunnel at 127.0.0.1:51820, handing this device's connections to 10.7.0.1 back to it.
///
/// Runs while AltStore is in the foreground or something is using it, so other apps that answer the same tunnel (SideStore, SideInstaller) can have the port otherwise.
final class WireGuardLoopback: @unchecked Sendable
{
    static let shared = WireGuardLoopback()
    static let appStoreURL = URL(string: "https://apps.apple.com/app/id1441195209")!
    
    /// This device's address inside the tunnel (`Address` below).
    private static let tunnelAddress = "10.7.0.10"
    private static let port: UInt16 = 51820
    private static let retryInterval: TimeInterval = 3
    
    // The same tunnel as SideStore's (github.com/SideStore/em_proxy), so one that's already in WireGuard works too.
    // These keys are public on purpose: the tunnel never leaves this device.
    private static let serverPrivateKey = "UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA="
    private static let clientPublicKey = "ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM="
    
    private static let configuration = """
    [Interface]
    PrivateKey = AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=
    Address = 10.7.0.10/24
    
    [Peer]
    PublicKey = kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=
    AllowedIPs = 10.7.0.1/32
    Endpoint = 127.0.0.1:51820
    
    """
    
    // Everything below is only accessed on this queue.
    private let queue = DispatchQueue(label: "io.altstore.wireguard-loopback", qos: .userInitiated)
    private var responder: WireGuardResponder
    private var source: DispatchSourceRead?
    private var buffer = [UInt8](repeating: 0, count: 65536)
    private var userCount = 0
    private var isInForeground = false
    private var isStopping = false
    private var isRetryScheduled = false
    private var lastPacketDate: Date?
    private var lastReplyDate: Date?
    
    private init()
    {
        // The keys are constants, so this can't fail.
        self.responder = try! WireGuardResponder(privateKey: Data(base64Encoded: Self.serverPrivateKey)!,
                                                 peerPublicKey: Data(base64Encoded: Self.clientPublicKey)!,
                                                 deviceAddress: [10, 7, 0, 1])
    }
    
    /// Keeps the loopback running until the matching `endUsing()`, even in the background.
    func beginUsing()
    {
        self.queue.sync {
            self.userCount += 1
            self.update()
        }
    }
    
    func endUsing()
    {
        self.queue.sync {
            self.userCount -= 1
            self.update()
        }
    }
    
    func setInForeground(_ isInForeground: Bool)
    {
        self.queue.sync {
            guard self.isInForeground != isInForeground else { return }
            self.isInForeground = isInForeground
            
            // iOS may have disconnected our socket while we were suspended, so always start with a new one.
            if isInForeground
            {
                self.isRetryScheduled = false
                self.stop()
            }
            self.update()
        }
    }
    
    struct Activity
    {
        var isListening: Bool // Otherwise another app is answering the tunnel.
        var lastPacketDate: Date?
        var lastReplyDate: Date? // We only reply to packets from the right tunnel.
    }
    
    var activity: Activity
    {
        self.queue.sync { Activity(isListening: self.source != nil, lastPacketDate: self.lastPacketDate, lastReplyDate: self.lastReplyDate) }
    }
    
    /// Whether the tunnel is turned on in the WireGuard app.
    static var isTunnelActive: Bool
    {
        NetworkInterfaces.addresses.contains { $0.address == self.tunnelAddress }
    }
    
    /// Writes the tunnel's configuration to a file the WireGuard app can import. The file's name becomes the tunnel's.
    static func makeConfigurationFile() throws -> URL
    {
        let fileURL = FileManager.default.temporaryDirectory.appendingPathComponent("Loopback.conf")
        try Data(self.configuration.utf8).write(to: fileURL, options: .atomic)
        return fileURL
    }
}

private extension WireGuardLoopback
{
    var isNeeded: Bool { self.isInForeground || self.userCount > 0 }
    
    func update()
    {
        if !self.isNeeded
        {
            self.stop()
        }
        else if self.source == nil && !self.isStopping && !self.isRetryScheduled
        {
            self.start()
        }
    }
    
    func stop()
    {
        guard let source = self.source else { return }
        self.source = nil
        self.isStopping = true // Until the socket is closed, which frees the port.
        source.cancel()
    }
    
    func start()
    {
        let fileDescriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard fileDescriptor >= 0 else { return self.retry(errorCode: errno) }
        
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = Self.port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fileDescriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard result == 0, fcntl(fileDescriptor, F_SETFL, O_NONBLOCK) == 0 else
        {
            // Usually another app answering the same tunnel. It loops our packets back too for as long as it's running.
            let errorCode = errno
            close(fileDescriptor)
            return self.retry(errorCode: errorCode)
        }
        
        // Room for bursts while transferring apps.
        var bufferSize: Int32 = 1024 * 1024
        setsockopt(fileDescriptor, SOL_SOCKET, SO_RCVBUF, &bufferSize, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fileDescriptor, SOL_SOCKET, SO_SNDBUF, &bufferSize, socklen_t(MemoryLayout<Int32>.size))
        
        let source = DispatchSource.makeReadSource(fileDescriptor: fileDescriptor, queue: self.queue)
        source.setEventHandler { self.answerPackets(from: fileDescriptor) }
        source.setCancelHandler {
            close(fileDescriptor)
            self.isStopping = false
            self.update() // We may have been needed again in the meantime.
        }
        self.source = source
        source.resume()
    }
    
    func retry(errorCode: Int32)
    {
        guard !self.isRetryScheduled else { return }
        self.isRetryScheduled = true
        
        Logger.sideload.error("Couldn't listen for WireGuard, retrying. \(String(cString: strerror(errorCode)), privacy: .public)")
        
        self.queue.asyncAfter(deadline: .now() + Self.retryInterval) {
            self.isRetryScheduled = false
            self.update()
        }
    }
    
    func answerPackets(from fileDescriptor: Int32)
    {
        // Return to the queue now and then so beginUsing() and friends aren't kept waiting. We're called again if there's more.
        for _ in 0 ..< 256
        {
            var sender = sockaddr_in()
            var senderSize = socklen_t(MemoryLayout<sockaddr_in>.size)
            
            let count = withUnsafeMutablePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fileDescriptor, &self.buffer, self.buffer.count, 0, $0, &senderSize) }
            }
            
            guard count >= 0 else
            {
                let errorCode = errno
                if errorCode != EAGAIN && errorCode != EINTR
                {
                    self.stop()
                    self.retry(errorCode: errorCode)
                }
                return
            }
            
            self.lastPacketDate = Date()
            guard let reply = self.responder.reply(to: Array(self.buffer[..<count])) else { continue }
            self.lastReplyDate = Date()
            
            // If this fails the packet is lost, which TCP recovers from.
            _ = withUnsafePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fileDescriptor, reply, reply.count, 0, $0, senderSize) }
            }
        }
    }
}
