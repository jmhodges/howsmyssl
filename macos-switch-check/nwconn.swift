// Network.framework client: an NWConnection with TLS and no TLS settings of
// its own, so the ClientHello is whatever Network.framework sends by
// default on this macOS. It sends a plain HTTP/1.0 GET and saves the body.
//
// Usage: nwconn <host> <port> <path> <out-file> [anchor-ca.pem]
//
// With no anchor, the server's certificate is checked against the system's
// trust store. With an anchor, that one connection's trust check uses the
// given CA as its only anchor: still a full verification, never a bypass.
import Foundation
import Network
import Security

let args = CommandLine.arguments
guard args.count >= 5, let portNum = UInt16(args[2]), let port = NWEndpoint.Port(rawValue: portNum) else {
  FileHandle.standardError.write("usage: nwconn <host> <port> <path> <out> [anchor.pem]\n".data(using: .utf8)!)
  exit(2)
}
let host = args[1]
let path = args[3]
let out = URL(fileURLWithPath: args[4])
let anchors: [SecCertificate]? = args.count >= 6 ? loadPEM(args[5]) : nil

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

func fail(_ msg: String) -> Never {
  try? ("ERROR: " + msg).write(to: out, atomically: true, encoding: .utf8)
  exit(1)
}

let queue = DispatchQueue(label: "nwconn")
let tls = NWProtocolTLS.Options()
if let anchors {
  sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, secTrust, complete in
    let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
    SecTrustSetAnchorCertificates(trust, anchors as CFArray)
    SecTrustSetAnchorCertificatesOnly(trust, true)
    var err: CFError?
    complete(SecTrustEvaluateWithError(trust, &err))
  }, queue)
}
let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: params)

var body = Data()
func receive() {
  conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { data, _, isComplete, err in
    if let data { body.append(data) }
    if let err, body.isEmpty { fail("receive: \(err)") }
    if isComplete || err != nil {
      let sep = Data("\r\n\r\n".utf8)
      guard let r = body.range(of: sep) else { fail("no header end in \(body.count) bytes") }
      let head = String(decoding: body[..<r.lowerBound], as: UTF8.self)
      try? head.write(to: URL(fileURLWithPath: args[4] + ".headers.txt"), atomically: true, encoding: .utf8)
      try? body[r.upperBound...].write(to: out)
      conn.cancel()
      exit(0)
    }
    receive()
  }
}

conn.stateUpdateHandler = { state in
  switch state {
  case .ready:
    var meta = ""
    if let m = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
      let sm = m.securityProtocolMetadata
      meta = "tls_version=\(sec_protocol_metadata_get_negotiated_tls_protocol_version(sm).rawValue) cipher=\(sec_protocol_metadata_get_negotiated_tls_ciphersuite(sm).rawValue)\n"
    }
    try? meta.write(to: URL(fileURLWithPath: args[4] + ".metrics.txt"), atomically: true, encoding: .utf8)
    let req = "GET \(path) HTTP/1.0\r\nHost: \(host):\(portNum)\r\nUser-Agent: nwconn-switch-check\r\nAccept: application/json\r\n\r\n"
    conn.send(content: Data(req.utf8), completion: .contentProcessed { err in
      if let err { fail("send: \(err)") }
      receive()
    })
  case .waiting(let err):
    fail("waiting: \(err)")
  case .failed(let err):
    fail("failed: \(err)")
  default:
    break
  }
}
conn.start(queue: queue)
queue.asyncAfter(deadline: .now() + 20) { fail("timeout") }
dispatchMain()
