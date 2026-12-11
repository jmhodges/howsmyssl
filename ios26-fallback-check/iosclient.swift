// Copy of ../ios-switch-check/iosclient.swift for the iOS 26 fallback check, with a
// longer timeout (60 s, 90 s for the web view), so a client's own TLS retry
// has room to happen before the test gives up.
// iOS command-line client, built for the iOS simulator and run inside it by
// `xcrun simctl spawn`. It uses no TLS settings of its own, so the
// ClientHello is whatever the simulator's URLSession or Network.framework
// sends by default. It prints the response body to stdout, and to stderr
// the OS it runs on and where the TLS libraries it loaded come from (the
// simulator runtime's own copies, or the host Mac's).
//
// Usage: iosclient urlsession <url> [anchor-der-base64]
//        iosclient nw <host> <port> <path> [anchor-der-base64]
//
// With no anchor, the server's certificate is checked against the
// simulator's trust store (the dev CA added with `simctl keychain
// add-root-cert`). With an anchor, that one request's trust check uses the
// given CA as its only anchor: still a full verification, never a bypass.
// Either way the ClientHello is the same, because trust is checked after it
// is sent.
import Foundation
import MachO
import Network
import Security

func err(_ s: String) { FileHandle.standardError.write((s + "\n").data(using: .utf8)!) }

func anchorsFrom(_ b64: String?) -> [SecCertificate]? {
  guard let b64, !b64.isEmpty, let d = Data(base64Encoded: b64),
        let c = SecCertificateCreateWithData(nil, d as CFData) else { return nil }
  return [c]
}

func report() {
  err("os: \(ProcessInfo.processInfo.operatingSystemVersionString)")
  let env = ProcessInfo.processInfo.environment
  for k in ["SIMULATOR_RUNTIME_VERSION", "SIMULATOR_RUNTIME_BUILD_VERSION", "SIMULATOR_MODEL_IDENTIFIER", "SIMULATOR_DEVICE_NAME"] {
    err("env \(k)=\(env[k] ?? "")")
  }
  let wanted = ["Network.framework/", "libboringssl", "CFNetwork.framework/", "Security.framework/", "libcoretls", "libnetwork"]
  for i in 0..<_dyld_image_count() {
    guard let c = _dyld_get_image_name(i) else { continue }
    let name = String(cString: c)
    if wanted.contains(where: { name.contains($0) }) { err("image: \(name)") }
  }
}

func finish(_ code: Int32) -> Never {
  report()
  exit(code)
}

final class Delegate: NSObject, URLSessionTaskDelegate {
  let anchors: [SecCertificate]?
  init(anchors: [SecCertificate]?) { self.anchors = anchors }
  func urlSession(_ session: URLSession, task: URLSessionTask,
                  didReceive challenge: URLAuthenticationChallenge,
                  completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard let anchors,
          challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
          let trust = challenge.protectionSpace.serverTrust else {
      completionHandler(.performDefaultHandling, nil)
      return
    }
    SecTrustSetAnchorCertificates(trust, anchors as CFArray)
    SecTrustSetAnchorCertificatesOnly(trust, true)
    var e: CFError?
    if SecTrustEvaluateWithError(trust, &e) {
      completionHandler(.useCredential, URLCredential(trust: trust))
    } else {
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
  }
  func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
    for t in metrics.transactionMetrics {
      let v = t.negotiatedTLSProtocolVersion.map { String(format: "0x%04x", $0.rawValue) } ?? "-"
      let c = t.negotiatedTLSCipherSuite.map { String(format: "0x%04x", $0.rawValue) } ?? "-"
      err("metrics: protocol=\(t.networkProtocolName ?? "-") tls_version=\(v) cipher=\(c) reused=\(t.isReusedConnection)")
    }
  }
}

let args = CommandLine.arguments
guard args.count >= 3 else { err("usage: iosclient urlsession|nw ..."); exit(2) }

switch args[1] {
case "urlsession":
  guard let url = URL(string: args[2]) else { err("bad url"); exit(2) }
  let delegate = Delegate(anchors: anchorsFrom(args.count >= 4 ? args[3] : nil))
  let config = URLSessionConfiguration.ephemeral
  config.timeoutIntervalForRequest = 60
  let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
  var code: Int32 = 0
  let done = DispatchSemaphore(value: 0)
  session.dataTask(with: url) { data, _, e in
    if let e {
      print("ERROR: " + String(describing: e))
      code = 1
    } else {
      print(String(decoding: data ?? Data(), as: UTF8.self))
    }
    done.signal()
  }.resume()
  done.wait()
  session.finishTasksAndInvalidate()
  Thread.sleep(forTimeInterval: 0.3)
  finish(code)

case "nw":
  guard args.count >= 5, let pn = UInt16(args[3]), let port = NWEndpoint.Port(rawValue: pn) else {
    err("usage: iosclient nw <host> <port> <path> [anchor]"); exit(2)
  }
  let host = args[2], path = args[4]
  let anchors = anchorsFrom(args.count >= 6 ? args[5] : nil)
  let queue = DispatchQueue(label: "nw")
  let tls = NWProtocolTLS.Options()
  if let anchors {
    sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, st, complete in
      let trust = sec_trust_copy_ref(st).takeRetainedValue()
      SecTrustSetAnchorCertificates(trust, anchors as CFArray)
      SecTrustSetAnchorCertificatesOnly(trust, true)
      var e: CFError?
      complete(SecTrustEvaluateWithError(trust, &e))
    }, queue)
  }
  let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
  var body = Data()
  func fail(_ m: String) -> Never { print("ERROR: " + m); finish(1) }
  func receive() {
    conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { data, _, isComplete, e in
      if let data { body.append(data) }
      if let e, body.isEmpty { fail("receive: \(e)") }
      if isComplete || e != nil {
        guard let r = body.range(of: Data("\r\n\r\n".utf8)) else { fail("no header end in \(body.count) bytes") }
        err("headers: " + String(decoding: body[..<r.lowerBound], as: UTF8.self).replacingOccurrences(of: "\r\n", with: " | "))
        print(String(decoding: body[r.upperBound...], as: UTF8.self))
        conn.cancel()
        finish(0)
      }
      receive()
    }
  }
  conn.stateUpdateHandler = { state in
    switch state {
    case .ready:
      if let m = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
        let sm = m.securityProtocolMetadata
        err("metrics: tls_version=\(sec_protocol_metadata_get_negotiated_tls_protocol_version(sm).rawValue) cipher=\(sec_protocol_metadata_get_negotiated_tls_ciphersuite(sm).rawValue)")
      }
      let req = "GET \(path) HTTP/1.0\r\nHost: \(host):\(pn)\r\nUser-Agent: ios-nw-switch-check\r\nAccept: application/json\r\n\r\n"
      conn.send(content: Data(req.utf8), completion: .contentProcessed { e in
        if let e { fail("send: \(e)") }
        receive()
      })
    case .waiting(let e): fail("waiting: \(e)")
    case .failed(let e): fail("failed: \(e)")
    default: break
    }
  }
  conn.start(queue: queue)
  queue.asyncAfter(deadline: .now() + 60) { fail("timeout") }
  dispatchMain()

default:
  err("unknown mode \(args[1])")
  exit(2)
}
