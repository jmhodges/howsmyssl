// Copy of ../ios-switch-check/wkcheck.swift for the iOS 26 fallback check, with a
// longer timeout (60 s, 90 s for the web view), so a client's own TLS retry
// has room to happen before the test gives up.
// A one-screen iOS app that loads the check URL in a WKWebView and prints
// the page's text to stdout, then exits. WKWebView fetches through
// WebKit's own networking process, so this is the web view's ClientHello,
// not this app's. Run by `xcrun simctl launch` in the simulator.
//
// Settings come from the environment (SIMCTL_CHILD_ on the host side):
//   CHECK_URL     the URL to load
//   CHECK_ANCHOR  optional base64 DER of a CA to use as the only anchor if
//                 the system trust check fails (a full check, never a bypass)
import UIKit
import WebKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate, WKNavigationDelegate {
  var window: UIWindow?
  var web: WKWebView?

  func say(_ s: String) {
    print(s)
    fflush(stdout)
  }

  func application(_ application: UIApplication,
                   didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
    let env = ProcessInfo.processInfo.environment
    say("WKINFO os=\(ProcessInfo.processInfo.operatingSystemVersionString) runtime=\(env["SIMULATOR_RUNTIME_VERSION"] ?? "")")
    let w = UIWindow(frame: UIScreen.main.bounds)
    let vc = UIViewController()
    w.rootViewController = vc
    w.makeKeyAndVisible()
    window = w
    let cfg = WKWebViewConfiguration()
    cfg.websiteDataStore = .nonPersistent()
    let web = WKWebView(frame: vc.view.bounds, configuration: cfg)
    web.navigationDelegate = self
    vc.view.addSubview(web)
    self.web = web
    let url = URL(string: env["CHECK_URL"] ?? "https://localhost:10443/a/check")!
    web.load(URLRequest(url: url))
    DispatchQueue.main.asyncAfter(deadline: .now() + 90) {
      self.say("WKRESULT ERROR: timeout")
      exit(1)
    }
    return true
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    webView.evaluateJavaScript("document.body ? document.body.innerText : document.documentElement.innerText") { r, e in
      if let s = r as? String {
        self.say("WKRESULT " + s.replacingOccurrences(of: "\n", with: " "))
        exit(0)
      }
      self.say("WKRESULT ERROR: script: \(String(describing: e))")
      exit(1)
    }
  }

  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
    say("WKRESULT ERROR: didFail: \(error)")
    exit(1)
  }

  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    say("WKRESULT ERROR: didFailProvisional: \(error)")
    exit(1)
  }

  func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
               completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
          let trust = challenge.protectionSpace.serverTrust else {
      completionHandler(.performDefaultHandling, nil)
      return
    }
    var e: CFError?
    if SecTrustEvaluateWithError(trust, &e) {
      say("WKINFO trust=system")
      completionHandler(.useCredential, URLCredential(trust: trust))
      return
    }
    if let b64 = ProcessInfo.processInfo.environment["CHECK_ANCHOR"], let d = Data(base64Encoded: b64),
       let c = SecCertificateCreateWithData(nil, d as CFData) {
      SecTrustSetAnchorCertificates(trust, [c] as CFArray)
      SecTrustSetAnchorCertificatesOnly(trust, true)
      if SecTrustEvaluateWithError(trust, &e) {
        say("WKINFO trust=anchor")
        completionHandler(.useCredential, URLCredential(trust: trust))
        return
      }
    }
    say("WKINFO trust=failed \(String(describing: e))")
    completionHandler(.cancelAuthenticationChallenge, nil)
  }
}
