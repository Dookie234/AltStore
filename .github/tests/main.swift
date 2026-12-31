// Tests PairingServiceFinder.swift against stand-ins for the pairing service. Run by build-altstore.yml.

import Foundation
import Darwin

var failureCount = 0
func check(_ name: String, _ isPassing: Bool)
{
    print(isPassing ? "PASS" : "FAIL", name)
    if !isPassing { failureCount += 1 }
}

enum Behavior { case service, echo, garbage, mute }

/// Listens on 127.0.0.1 and returns its port.
func startServer(_ behavior: Behavior, port: UInt16 = 0) -> UInt16
{
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        precondition(bind(listener, $0, size) == 0 && listen(listener, 64) == 0 && getsockname(listener, $0, &size) == 0)
    } }
    
    Thread.detachNewThread {
        while true
        {
            let client = accept(listener, nil, nil)
            guard client >= 0 else { return }
            Thread.detachNewThread {
                defer { close(client) }
                var buffer = [UInt8](repeating: 0, count: 4096)
                let count = recv(client, &buffer, buffer.count, 0)
                guard count > 0 else { return }
                
                switch behavior
                {
                case .service:
                    // Answer only what the real service would: its magic, the right length, and a handshake.
                    guard count > 11, buffer.starts(with: Array("RPPairing".utf8)), Int(buffer[9]) << 8 | Int(buffer[10]) == count - 11,
                          let json = try? JSONSerialization.jsonObject(with: Data(buffer[11 ..< count])) as? [String: Any],
                          json["originatedBy"] as? String == "host", String(data: Data(buffer[11 ..< count]), encoding: .utf8)!.contains(#""handshake":{"_0":{"hostOptions":{"attemptPairVerify":true},"wireProtocolVersion":19}}"#)
                    else { return }
                    let body = Array(#"{"message":{"plain":{"_0":{"response":{"_1":{"handshake":{}}}}}},"originatedBy":"device","sequenceNumber":0}"#.utf8)
                    let reply = Array("RPPairing".utf8) + [UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
                    send(client, Array(reply[..<5]), 5, 0) // In two parts, as TCP may.
                    usleep(50_000)
                    send(client, Array(reply[5...]), reply.count - 5, 0)
                case .echo: send(client, buffer, count, 0)
                case .garbage: send(client, Array("HTTP/1.1 400 Bad Request\r\n\r\n".utf8), 28, 0)
                case .mute: sleep(10)
                }
            }
        }
    }
    return UInt16(bigEndian: address.sin_port)
}

let host = "127.0.0.1"
let service = startServer(.service), echo = startServer(.echo), garbage = startServer(.garbage), mute = startServer(.mute)

check("connects to an open port", PairingServiceFinder.connect(to: host, port: service, timeout: 1) == .accepted)
check("a closed port is refused", PairingServiceFinder.connect(to: host, port: 1, timeout: 1) == .refused)
if case .silent = PairingServiceFinder.connect(to: "10.255.255.1", port: 49152, timeout: 0.5) { check("no answer is silent", true) } else { check("no answer is silent", false) }
check("recognizes the pairing service", PairingServiceFinder.isPairingService(at: host, port: service))
check("our own greeting coming back isn't it", !PairingServiceFinder.isPairingService(at: host, port: echo))
check("another protocol isn't it", !PairingServiceFinder.isPairingService(at: host, port: garbage))
let muteStart = Date()
check("gives up on a service that says nothing", !PairingServiceFinder.isPairingService(at: host, port: mute, timeout: 1) && -muteStart.timeIntervalSinceNow < 3)

// Every dynamic port, with the service near the end and decoys on the way.
let far = startServer(.service, port: 65011); _ = startServer(.echo, port: 50123); _ = startServer(.garbage, port: 60321)
let others: Set<UInt16> = [service]
let ports = ((PairingServiceFinder.defaultPort + 1) ... UInt16.max).filter { !others.contains($0) }
var lastProgress = 0.0, isProgressMonotonic = true
let searchStart = Date()
let found = PairingServiceFinder.search(host, ports: ports, connectionsPerSecond: 4000) { isProgressMonotonic = isProgressMonotonic && $0 >= lastProgress; lastProgress = $0 }
print("searched in \(-searchStart.timeIntervalSinceNow) s")
check("search finds the service among all ports", found == far)
check("progress only goes up", isProgressMonotonic && lastProgress > 0.9)
check("search without a service finds nothing", PairingServiceFinder.search(host, ports: Array(50_100 ... 50_200), connectionsPerSecond: 4000) { _ in } == nil)

let pacedStart = Date()
_ = PairingServiceFinder.search(host, ports: Array(20_000 ..< 20_564), connectionsPerSecond: 250) { _ in }
let pacedDuration = -pacedStart.timeIntervalSinceNow
check("keeps to 250 connections a second (\(pacedDuration) s)", pacedDuration > 1.8 && pacedDuration < 6)

let openDescriptors = (0 ..< 1024).filter { fcntl(Int32($0), F_GETFD) != -1 }.count
check("closes its connections (\(openDescriptors) open)", openDescriptors < 60)
check("lists this device's addresses", NetworkInterfaces.addresses.contains { $0.address == "127.0.0.1" && $0.name == "lo0" })

// Not a check: whether the loop NetworkInterfaces replaced ever ended when nothing matched.
var interfaces: UnsafeMutablePointer<ifaddrs>?
getifaddrs(&interfaces)
var steps = 0
_ = sequence(first: interfaces, next: { $0?.pointee.ifa_next }).contains { _ in steps += 1; return steps >= 100_000 }
print(steps >= 100_000 ? "NOTE the old loop never ended" : "NOTE the old loop ended after \(steps) interfaces")

print(failureCount == 0 ? "ALL PASS" : "\(failureCount) FAILED")
exit(failureCount == 0 ? 0 : 1)
