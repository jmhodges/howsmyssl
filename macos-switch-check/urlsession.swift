// URLSession client with no TLS settings of its own, so the ClientHello is
// whatever Apple's URLSession sends by default on this macOS.
//
// Usage: urlsession <url> <out-file> [anchor-ca.pem]
//
// With no anchor, the server's certificate is checked against the system's
// trust store (the dev CA added to the System keychain for the run). With an
// anchor, that one request's trust check uses the given CA as its only
// anchor: still a full verification, never a bypass. Either way the
// ClientHello is the same, because trust is checked after it is sent.
import Foundation
import Security

let args = CommandLine.arguments
guard args.count >= 3, let url = URL(string: args[1]) else {
  FileHandle.standardError.write("usage: urlsession <url> <out> [anchor.pem]\n".data(using: .utf8)!)
  exit(2)
}
let out = URL(fileURLWithPath: args[2])
let anchors: [SecCertificate]? = args.count >= 4 ? loadPEM(args[3]) : nil

func loadPEM(_ path: String) -> [SecCertificate] {
  let text = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
  var certs: [SecCertificate] = []
  var b64 = ""
  var inside = false
  for line in text.split(whereSeparator: \.isNewline) {
    if line.hasPrefix("-----BEGIN CERTIFICATE") { inside = true; b64 = ""; continue }
    if line.hasPrefix("-----END CERTIFICATE") {
      inside = false
      if let d = Data(base64Encoded: b64), let c = SecCertificateCreateWithData(nil, d as CFData) {
        certs.append(c)
      }
      continue
    }
    if inside { b64 += line.trimmingCharacters(in: .whitespaces) }
  }
  return certs
}

final class Delegate: NSObject, URLSessionTaskDelegate {
  let anchors: [SecCertificate]?
  var metricsLine = ""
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
    var err: CFError?
    if SecTrustEvaluateWithError(trust, &err) {
      completionHandler(.useCredential, URLCredential(trust: trust))
    } else {
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
    for t in metrics.transactionMetrics {
      let v = t.negotiatedTLSProtocolVersion.map { String(format: "0x%04x", $0.rawValue) } ?? "-"
      let c = t.negotiatedTLSCipherSuite.map { String(format: "0x%04x", $0.rawValue) } ?? "-"
      metricsLine += "protocol=\(t.networkProtocolName ?? "-") tls_version=\(v) cipher=\(c) reused=\(t.isReusedConnection)\n"
    }
  }
}

let delegate = Delegate(anchors: anchors)
let config = URLSessionConfiguration.ephemeral
config.timeoutIntervalForRequest = 20
let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
let done = DispatchSemaphore(value: 0)
var code: Int32 = 0
session.dataTask(with: url) { data, resp, err in
  if let err {
    try? ("ERROR: " + String(describing: err)).write(to: out, atomically: true, encoding: .utf8)
    code = 1
  } else {
    try? (data ?? Data()).write(to: out)
  }
  done.signal()
}.resume()
done.wait()
session.finishTasksAndInvalidate()
Thread.sleep(forTimeInterval: 0.2)
try? delegate.metricsLine.write(to: URL(fileURLWithPath: args[2] + ".metrics.txt"), atomically: true, encoding: .utf8)
exit(code)
