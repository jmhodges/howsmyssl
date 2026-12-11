// Headless check of the platform's own TLS, run by app_process from an adb
// shell, so it needs no activity, window or launcher (which crash on some
// newer emulator images on GitHub's runners). HttpsURLConnection over an
// SSLContext from the default provider (Conscrypt), whose trust store holds
// only the development CA: trust doesn't change what the ClientHello offers.
//
// Usage: CLASSPATH=probe.jar app_process /system/bin org.howsmyssl.switchcheck.Probe <url> <ca.pem>
package org.howsmyssl.switchcheck;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URL;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public class Probe {
  public static void main(String[] args) {
    // Exit on our own: on the Android 16 image the VM outlived main (the
    // kept-alive connection and its threads), so app_process, and the adb
    // shell around it, never returned and the job hit its timeout.
    int code = 0;
    try {
      run(args);
    } catch (Throwable t) {
      t.printStackTrace();
      code = 1;
    }
    System.out.flush();
    System.err.flush();
    System.exit(code);
  }

  private static void run(String[] args) throws Exception {
    InputStream in = new FileInputStream(args[1]);
    X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    in.close();
    KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
    ks.load(null, null);
    ks.setCertificateEntry("devca", ca);
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(ks);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, tmf.getTrustManagers(), null);
    System.err.println("sslcontext_provider=" + ctx.getProvider().getName());
    HttpsURLConnection c = (HttpsURLConnection) new URL(args[0]).openConnection();
    c.setSSLSocketFactory(ctx.getSocketFactory());
    c.setConnectTimeout(20000);
    c.setReadTimeout(20000);
    c.setUseCaches(false);
    System.err.println("http_status=" + c.getResponseCode());
    System.err.println("cipher_suite=" + c.getCipherSuite());
    InputStream body = c.getInputStream();
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = body.read(buf)) > 0) {
      b.write(buf, 0, n);
    }
    body.close();
    c.disconnect();
    System.out.print(b.toString("UTF-8"));
  }
}
