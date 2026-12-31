//
//  OnDeviceConnection.swift
//  AltStore
//
//  Checks the connection to this device through the loopback VPN, and says what's wrong with it.
//

import Foundation
import AltStoreCore

final class OnDeviceConnection: @unchecked Sendable
{
    static let shared = OnDeviceConnection()
    static let host = "10.7.0.1"
    
    enum Status: Equatable
    {
        case connected
        case searching(Double)
        case noWiFi
        case loopbackOff
        case loopbackTaken
        case loopbackQuiet
        case wrongTunnel
        case noAnswer(errorCode: Int32)
        case serviceNotFound
    }
    
    private static let portKey = "pairingServicePort"
    private static let searchInterval: TimeInterval = 5 * 60 // Before searching again without success.
    
    private let queue = DispatchQueue(label: "io.altstore.on-device-connection", qos: .userInitiated)
    private let searchQueue = DispatchQueue(label: "io.altstore.pairing-service-search", qos: .utility)
    
    // Everything below is protected by this lock.
    private let lock = NSLock()
    private var currentPort = PairingServiceFinder.defaultPort
    private var isPortVerified = false
    private var searchProgress: Double?
    private var failedSearchDate: Date?
    
    private init()
    {
        let savedPort = UserDefaults.standard.integer(forKey: Self.portKey)
        if let port = UInt16(exactly: savedPort), port > 0
        {
            self.currentPort = port
        }
    }
    
    /// The port of the pairing service.
    var port: UInt16 { self.lock.withLock { self.currentPort } }
    
    func status() async -> Status
    {
        // Starts answering WireGuard, if we aren't already.
        WireGuardLoopback.shared.beginUsing()
        defer { WireGuardLoopback.shared.endUsing() }
        
        return await withCheckedContinuation { continuation in
            self.queue.async { continuation.resume(returning: self.check()) }
        }
    }
}

private extension OnDeviceConnection
{
    func check() -> Status
    {
        if let progress = self.lock.withLock({ self.searchProgress }) { return .searching(progress) }
        
        let startDate = Date()
        let (port, isVerified) = self.lock.withLock { (self.currentPort, self.isPortVerified) }
        
        // Normally connects in a few ms.
        var answer = PairingServiceFinder.connect(to: Self.host, port: port, timeout: 1)
        if case .silent = answer, WireGuardLoopback.isTunnelActive
        {
            // WireGuard only retries its handshake every 5 seconds, so give it time if the tunnel is on but not ready yet.
            answer = PairingServiceFinder.connect(to: Self.host, port: port, timeout: 6)
        }
        
        switch answer
        {
        case .accepted:
            if isVerified { return .connected }
            
            if PairingServiceFinder.isPairingService(at: Self.host, port: port)
            {
                self.lock.withLock { self.isPortVerified = true }
                return .connected
            }
            
        case .refused: break
        case .silent(let errorCode): return self.reasonForSilence(since: startDate, errorCode: errorCode)
        }
        
        // The loopback works, but the pairing service is on another port.
        guard Self.isOnWiFi else { return .noWiFi } // Without Wi-Fi iOS refuses connections to every port.
        guard Self.hasLoopback else { return .loopbackOff } // So this was something else on the network.
        
        self.lock.withLock { self.isPortVerified = false }
        
        if port != PairingServiceFinder.defaultPort
        {
            // Restarting the device usually returns it to the default port.
            self.use(PairingServiceFinder.defaultPort)
            return .searching(0)
        }
        
        if let failedSearchDate = self.lock.withLock({ self.failedSearchDate }), -failedSearchDate.timeIntervalSinceNow < Self.searchInterval
        {
            // Something accepts connections there but didn't return our greeting, so just try it like AltStore always has.
            return answer == .accepted ? .connected : .serviceNotFound
        }
        
        self.search(isDefaultPortOpen: answer == .accepted)
        return .searching(0)
    }
    
    func reasonForSilence(since startDate: Date, errorCode: Int32) -> Status
    {
        guard Self.hasLoopback else { return .loopbackOff }
        
        if WireGuardLoopback.isTunnelActive
        {
            let activity = WireGuardLoopback.shared.activity
            guard activity.isListening else { return .loopbackTaken }
            guard let lastPacketDate = activity.lastPacketDate, lastPacketDate >= startDate else { return .loopbackQuiet }
            guard let lastReplyDate = activity.lastReplyDate, lastReplyDate >= startDate else { return .wrongTunnel }
        }
        
        return Self.isOnWiFi ? .noAnswer(errorCode: errorCode) : .noWiFi
    }
    
    func search(isDefaultPortOpen: Bool)
    {
        self.lock.withLock { self.searchProgress = 0 }
        WireGuardLoopback.shared.beginUsing()
        
        self.searchQueue.async {
            defer { WireGuardLoopback.shared.endUsing() }
            Logger.sideload.notice("Pairing service isn't on port \(PairingServiceFinder.defaultPort, privacy: .public) (open: \(isDefaultPortOpen, privacy: .public)). Searching...")
            
            let ports = Array((PairingServiceFinder.defaultPort + 1) ... UInt16.max)
            let port = PairingServiceFinder.search(Self.host, ports: ports) { progress in
                self.lock.withLock { self.searchProgress = progress }
            }
            
            if let port
            {
                Logger.sideload.notice("Found pairing service on port \(port, privacy: .public).")
                self.use(port)
            }
            else
            {
                Logger.sideload.error("Couldn't find the pairing service on any port.")
            }
            
            self.lock.withLock {
                self.isPortVerified = (port != nil)
                self.failedSearchDate = (port == nil) ? Date() : nil
                self.searchProgress = nil
            }
        }
    }
    
    func use(_ port: UInt16)
    {
        self.lock.withLock { self.currentPort = port }
        UserDefaults.standard.set(Int(port), forKey: Self.portKey)
    }
}

private extension OnDeviceConnection
{
    /// Whether a VPN has the addresses LocalDevVPN and our WireGuard tunnel use.
    static var hasLoopback: Bool
    {
        NetworkInterfaces.addresses.contains { $0.name.hasPrefix("utun") && $0.address.hasPrefix("10.7.0.") }
    }
    
    /// Whether we're on Wi-Fi or sharing a Personal Hotspot.
    static var isOnWiFi: Bool
    {
        NetworkInterfaces.addresses.contains { ($0.name.hasPrefix("en") || $0.name.hasPrefix("bridge")) && !$0.address.hasPrefix("169.254.") }
    }
}

extension OnDeviceConnection.Status
{
    var localizedDescription: String
    {
        switch self
        {
        case .connected: return String(localized: "The remote AltServer is ready to sideload apps.")
        case .searching(let progress): return String(localized: "Looking for this device's pairing service (\(Int(progress * 100))%). This can take a minute, so keep AltStore open.")
        case .noWiFi: return String(localized: "Join a Wi-Fi network. iOS doesn't allow this connection over cellular data.")
        case .loopbackOff: return String(localized: "Turn on Loopback in WireGuard (or LocalDevVPN), then come back.")
        case .loopbackTaken: return String(localized: "Loopback is on, but another app is answering it. Close a-Shell, SideInstaller, and SideStore in the App Switcher.")
        case .loopbackQuiet: return String(localized: "Loopback is on, but WireGuard isn't sending anything to AltStore. Turn Loopback off and on again.")
        case .wrongTunnel: return String(localized: "The tunnel in WireGuard isn't the one AltStore uses. Delete it, then tap 'Add Loopback to WireGuard'.")
        case .noAnswer(let errorCode): return String(localized: "Loopback works, but this device didn't answer (error \(Int(errorCode))). Turn on Developer Mode, then restart this device.")
        case .serviceNotFound: return String(localized: "This device's pairing service isn't running. Turn on Developer Mode, then restart this device.")
        }
    }
}
