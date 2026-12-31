//
//  PairingServiceFinder.swift
//  AltStore
//
//  Finds the port this device's pairing service listens on.
//

import Foundation
import Darwin

/// iOS gives its pairing service the first free dynamic port at startup. That's usually 49152, but not always, so we may have to look for it.
///
/// Everything here blocks, so call it from a background queue.
enum PairingServiceFinder
{
    static let defaultPort: UInt16 = 49152
    
    enum Answer: Equatable
    {
        case accepted
        case refused
        case silent(errorCode: Int32) // Nothing came back.
    }
    
    /// Whether anything accepts connections at `port`.
    static func connect(to host: String, port: UInt16, timeout: TimeInterval) -> Answer
    {
        let (fileDescriptor, answer) = self.openConnection(to: host, port: port, timeout: timeout)
        if let fileDescriptor { close(fileDescriptor) }
        return answer
    }
    
    /// Whether `port` belongs to the pairing service, going by its answer to the greeting a computer opens with.
    static func isPairingService(at host: String, port: UInt16, timeout: TimeInterval = 5) -> Bool
    {
        guard let fileDescriptor = self.openConnection(to: host, port: port, timeout: timeout).fileDescriptor else { return false }
        defer { close(fileDescriptor) }
        
        let magic = Array("RPPairing".utf8)
        let greeting: [String: Any] = [
            "message": ["plain": ["_0": ["request": ["_0": ["handshake": ["_0": ["hostOptions": ["attemptPairVerify": true], "wireProtocolVersion": self.wireProtocolVersion] as [String: Any]]]]]]],
            "originatedBy": "host",
            "sequenceNumber": 0
        ]
        guard let body = try? JSONSerialization.data(withJSONObject: greeting, options: .sortedKeys) else { return false }
        
        let message = magic + [UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + Array(body)
        guard send(fileDescriptor, message, message.count, 0) == message.count else { return false }
        
        let deadline = Date().addingTimeInterval(timeout)
        guard let header = self.read(magic.count + 2, from: fileDescriptor, until: deadline), Array(header.prefix(magic.count)) == magic else { return false }
        
        let size = Int(header[magic.count]) << 8 | Int(header[magic.count + 1])
        guard let reply = self.read(size, from: fileDescriptor, until: deadline),
              let json = try? JSONSerialization.jsonObject(with: Data(reply)) as? [String: Any],
              let plain = (json["message"] as? [String: Any])?["plain"] as? [String: Any],
              let content = plain["_0"] as? [String: Any]
        else { return false }
        
        // A request would be our own greeting coming back.
        return content["response"] is [String: Any]
    }
    
    /// Tries every port in `ports`, returning the pairing service's. Takes about a minute for all dynamic ports, since iOS only refuses a few hundred connections a second.
    static func search(_ host: String, ports: [UInt16], connectionsPerSecond: Double = 250, timeout: TimeInterval = 2, progress: (Double) -> Void) -> UInt16?
    {
        let (port, silentPorts) = self.search(host, ports: ports, maximumConnections: 64, connectionsPerSecond: connectionsPerSecond, timeout: timeout, progress: progress)
        if let port { return port }
        
        // Give the ones that didn't answer another chance, more slowly. If most didn't, the connection itself is gone.
        guard !silentPorts.isEmpty, silentPorts.count < 2000, silentPorts.count < ports.count else { return nil }
        return self.search(host, ports: silentPorts, maximumConnections: 16, connectionsPerSecond: 50, timeout: timeout, progress: { _ in }).port
    }
}

private extension PairingServiceFinder
{
    static let wireProtocolVersion = 19
    
    static func openConnection(to host: String, port: UInt16, timeout: TimeInterval) -> (fileDescriptor: Int32?, answer: Answer)
    {
        let (fileDescriptor, errorCode) = self.beginConnecting(to: host, port: port)
        guard let fileDescriptor else { return (nil, self.answer(for: errorCode)) }
        
        var descriptor = pollfd(fd: fileDescriptor, events: Int16(POLLOUT), revents: 0)
        let count = poll(&descriptor, 1, Int32(timeout * 1000))
        
        let answer = count > 0 ? self.result(of: fileDescriptor, port: port) : .silent(errorCode: ETIMEDOUT)
        guard answer == .accepted else
        {
            close(fileDescriptor)
            return (nil, answer)
        }
        return (fileDescriptor, answer)
    }
    
    static func beginConnecting(to host: String, port: UInt16) -> (fileDescriptor: Int32?, errorCode: Int32)
    {
        let fileDescriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard fileDescriptor >= 0 else { return (nil, errno) }
        
        var isEnabled: Int32 = 1
        setsockopt(fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &isEnabled, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fileDescriptor, F_SETFL, O_NONBLOCK)
        
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr(host)
        
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fileDescriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        
        let errorCode = errno
        guard result == 0 || errorCode == EINPROGRESS else
        {
            close(fileDescriptor)
            return (nil, errorCode)
        }
        return (fileDescriptor, 0)
    }
    
    static func answer(for errorCode: Int32) -> Answer
    {
        switch errorCode
        {
        case 0: return .accepted
        case ECONNREFUSED, ECONNRESET: return .refused
        default: return .silent(errorCode: errorCode)
        }
    }
    
    /// The result of a connection that finished.
    static func result(of fileDescriptor: Int32, port: UInt16) -> Answer
    {
        var errorCode: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fileDescriptor, SOL_SOCKET, SO_ERROR, &errorCode, &size)
        guard errorCode == 0 else { return self.answer(for: errorCode) }
        
        // The loopback returns packets to the port they were sent to. If that happens to be this connection's own, it's connected to itself.
        var address = sockaddr_in()
        var addressSize = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fileDescriptor, $0, &addressSize) }
        }
        return nameResult == 0 && address.sin_port != port.bigEndian ? .accepted : .refused
    }
    
    static func read(_ count: Int, from fileDescriptor: Int32, until deadline: Date) -> [UInt8]?
    {
        var bytes: [UInt8] = []
        while bytes.count < count
        {
            var descriptor = pollfd(fd: fileDescriptor, events: Int16(POLLIN), revents: 0)
            let remainingTime = deadline.timeIntervalSinceNow
            guard remainingTime > 0, poll(&descriptor, 1, Int32(remainingTime * 1000)) > 0 else { return nil }
            
            var buffer = [UInt8](repeating: 0, count: count - bytes.count)
            let readCount = recv(fileDescriptor, &buffer, buffer.count, 0)
            guard readCount > 0 else { return nil }
            bytes += buffer[..<readCount]
        }
        return bytes
    }
    
    static func search(_ host: String, ports: [UInt16], maximumConnections: Int, connectionsPerSecond: Double, timeout: TimeInterval, progress: (Double) -> Void) -> (port: UInt16?, silentPorts: [UInt16])
    {
        var connections: [(fileDescriptor: Int32, port: UInt16, deadline: Date)] = []
        defer { connections.forEach { close($0.fileDescriptor) } }
        
        var silentPorts: [UInt16] = []
        var nextIndex = 0
        let startDate = Date()
        
        while nextIndex < ports.count || !connections.isEmpty
        {
            let allowedCount = -startDate.timeIntervalSinceNow * connectionsPerSecond + Double(maximumConnections)
            while nextIndex < ports.count, connections.count < maximumConnections, Double(nextIndex) < allowedCount
            {
                let port = ports[nextIndex]
                nextIndex += 1
                
                let (fileDescriptor, errorCode) = self.beginConnecting(to: host, port: port)
                if let fileDescriptor
                {
                    connections.append((fileDescriptor, port, Date().addingTimeInterval(timeout)))
                }
                else if case .silent = self.answer(for: errorCode)
                {
                    silentPorts.append(port)
                }
            }
            
            var descriptors = connections.map { pollfd(fd: $0.fileDescriptor, events: Int16(POLLOUT), revents: 0) }
            poll(&descriptors, nfds_t(descriptors.count), 20)
            
            var openPorts: [UInt16] = []
            var remainingConnections: [(fileDescriptor: Int32, port: UInt16, deadline: Date)] = []
            
            for (connection, descriptor) in zip(connections, descriptors)
            {
                if descriptor.revents != 0
                {
                    switch self.result(of: connection.fileDescriptor, port: connection.port)
                    {
                    case .accepted: openPorts.append(connection.port)
                    case .refused: break
                    case .silent: silentPorts.append(connection.port)
                    }
                    close(connection.fileDescriptor)
                }
                else if connection.deadline < Date()
                {
                    silentPorts.append(connection.port)
                    close(connection.fileDescriptor)
                }
                else
                {
                    remainingConnections.append(connection)
                }
            }
            connections = remainingConnections
            
            for port in openPorts where self.isPairingService(at: host, port: port, timeout: 3)
            {
                return (port, silentPorts)
            }
            
            progress(Double(nextIndex) / Double(max(ports.count, 1)))
        }
        
        return (nil, silentPorts)
    }
}

/// This device's IPv4 addresses, by the name of their network interface.
enum NetworkInterfaces
{
    static var addresses: [(name: String, address: String)]
    {
        var firstInterface: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&firstInterface) == 0 else { return [] }
        defer { freeifaddrs(firstInterface) }
        
        var addresses: [(name: String, address: String)] = []
        var nextInterface = firstInterface
        
        while let interface = nextInterface
        {
            nextInterface = interface.pointee.ifa_next
            guard let address = interface.pointee.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            
            var internetAddress = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &internetAddress, &buffer, socklen_t(buffer.count)) != nil else { continue }
            
            addresses.append((String(cString: interface.pointee.ifa_name), String(cString: buffer)))
        }
        return addresses
    }
}
