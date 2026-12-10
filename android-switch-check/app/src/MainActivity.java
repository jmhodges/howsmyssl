// Scratch measurement, not for main. (The file sits outside its package
// folder because the repository ignores every path named "howsmyssl".)
// A tiny app that asks a local howsmyssl
// server (reached through adb reverse as https://localhost:10443) to rate
// three of Android's own TLS stacks:
//
//   https   - HttpsURLConnection, the platform's own client (Conscrypt).
//   okhttp  - OkHttp 4.12.0 with its defaults (over the platform's Conscrypt).
//   webview - a WebView (Chromium's own network stack and BoringSSL).
//
// The app trusts the repository's development CA through its network
// security config. Each run is started with an intent extra "tag"; results go
// to files/<tag>-<client>.json and .meta.txt, and files/<tag>-done marks the
// end. Nothing here changes any TLS setting.
package org.howsmyssl.switchcheck;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.security.Provider;
import java.security.Security;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class MainActivity extends Activity {
  static final String TAG = "HSSC";
  static final String URL_CHECK = "https://localhost:10443/a/check";

  private String tag;
  private boolean webDone;
  private final StringBuilder webMeta = new StringBuilder();

  @Override
  protected void onCreate(Bundle b) {
    super.onCreate(b);
    tag = getIntent().getStringExtra("tag");
    if (tag == null) {
      tag = "manual";
    }
    final Handler ui = new Handler(Looper.getMainLooper());
    new Thread(new Runnable() {
      public void run() {
        write("env.txt", environment());
        runHttps();
        runOkHttp();
        ui.post(new Runnable() {
          public void run() {
            runWebView(ui);
          }
        });
      }
    }).start();
  }

  private String environment() {
    StringBuilder s = new StringBuilder();
    s.append("release=").append(Build.VERSION.RELEASE).append('\n');
    s.append("sdk_int=").append(Build.VERSION.SDK_INT).append('\n');
    if (Build.VERSION.SDK_INT >= 23) {
      s.append("security_patch=").append(Build.VERSION.SECURITY_PATCH).append('\n');
    }
    s.append("fingerprint=").append(Build.FINGERPRINT).append('\n');
    for (Provider p : Security.getProviders()) {
      s.append("provider=").append(p.getName()).append(' ').append(p.getInfo()).append('\n');
    }
    try {
      SSLContext ctx = SSLContext.getDefault();
      s.append("sslcontext_provider=").append(ctx.getProvider().getName()).append('\n');
      s.append("default_socket_factory=")
          .append(HttpsURLConnection.getDefaultSSLSocketFactory().getClass().getName()).append('\n');
      String[] protos = ctx.getDefaultSSLParameters().getProtocols();
      s.append("default_protocols=").append(join(protos)).append('\n');
    } catch (Exception e) {
      s.append("sslcontext_error=").append(e).append('\n');
    }
    return s.toString();
  }

  private void runHttps() {
    StringBuilder meta = new StringBuilder("engine=HttpsURLConnection (platform Conscrypt)\n");
    try {
      HttpsURLConnection c = (HttpsURLConnection) new URL(URL_CHECK).openConnection();
      c.setConnectTimeout(20000);
      c.setReadTimeout(20000);
      c.setUseCaches(false);
      int code = c.getResponseCode();
      meta.append("http_status=").append(code).append('\n');
      meta.append("cipher_suite=").append(c.getCipherSuite()).append('\n');
      meta.append("socket_factory=").append(c.getSSLSocketFactory().getClass().getName()).append('\n');
      write("https.json", readAll(c.getInputStream()));
      c.disconnect();
    } catch (Throwable t) {
      meta.append("error=").append(stack(t)).append('\n');
    }
    write("https.meta.txt", meta.toString());
  }

  private void runOkHttp() {
    StringBuilder meta = new StringBuilder("engine=OkHttp 4.12.0 defaults (over platform Conscrypt)\n");
    try {
      OkHttpClient client = new OkHttpClient();
      Request req = new Request.Builder().url(URL_CHECK).build();
      Response resp = client.newCall(req).execute();
      try {
        meta.append("http_status=").append(resp.code()).append('\n');
        meta.append("protocol=").append(resp.protocol()).append('\n');
        if (resp.handshake() != null) {
          meta.append("tls_version=").append(resp.handshake().tlsVersion().javaName()).append('\n');
          meta.append("cipher_suite=").append(resp.handshake().cipherSuite().javaName()).append('\n');
        }
        write("okhttp.json", resp.body().string());
      } finally {
        resp.close();
      }
    } catch (Throwable t) {
      meta.append("error=").append(stack(t)).append('\n');
    }
    write("okhttp.meta.txt", meta.toString());
  }

  private void runWebView(Handler ui) {
    webMeta.append("engine=WebView (Chromium network stack)\n");
    try {
      if (Build.VERSION.SDK_INT >= 26) {
        PackageInfo p = WebView.getCurrentWebViewPackage();
        if (p != null) {
          webMeta.append("webview_package=").append(p.packageName).append(' ')
              .append(p.versionName).append('\n');
        }
      }
      final WebView wv = new WebView(this);
      setContentView(wv);
      WebSettings ws = wv.getSettings();
      ws.setJavaScriptEnabled(true);
      ws.setCacheMode(WebSettings.LOAD_NO_CACHE);
      wv.clearCache(true);
      webMeta.append("user_agent=").append(ws.getUserAgentString()).append('\n');
      wv.setWebViewClient(new WebViewClient() {
        @Override
        public void onReceivedSslError(WebView view, android.webkit.SslErrorHandler h, SslError e) {
          // Only if the network security config's anchor didn't reach
          // WebView. Trust doesn't change the ClientHello.
          webMeta.append("ssl_error_proceeded=").append(e).append('\n');
          h.proceed();
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest r, WebResourceError e) {
          webMeta.append("load_error=").append(e.getErrorCode()).append(' ')
              .append(e.getDescription()).append('\n');
        }

        @Override
        public void onPageFinished(final WebView view, String url) {
          view.evaluateJavascript("document.body ? document.body.innerText : ''",
              new android.webkit.ValueCallback<String>() {
                public void onReceiveValue(String v) {
                  String body = v;
                  try {
                    body = String.valueOf(new org.json.JSONTokener(v).nextValue());
                  } catch (Exception e) {
                    webMeta.append("decode_error=").append(e).append('\n');
                  }
                  write("webview.json", body);
                  finishWeb();
                }
              });
        }
      });
      wv.loadUrl(URL_CHECK);
    } catch (Throwable t) {
      webMeta.append("error=").append(stack(t)).append('\n');
      finishWeb();
    }
    ui.postDelayed(new Runnable() {
      public void run() {
        if (!webDone) {
          webMeta.append("timeout=60s\n");
          finishWeb();
        }
      }
    }, 60000);
  }

  private synchronized void finishWeb() {
    if (webDone) {
      return;
    }
    webDone = true;
    write("webview.meta.txt", webMeta.toString());
    write("done", "done\n");
  }

  private void write(String name, String body) {
    String f = tag + "-" + name;
    try {
      FileOutputStream o = new FileOutputStream(new File(getFilesDir(), f));
      o.write(body.getBytes("UTF-8"));
      o.close();
    } catch (Exception e) {
      Log.e(TAG, "write " + f, e);
    }
    Log.i(TAG, f + " written, " + body.length() + " chars");
  }

  private static String readAll(InputStream in) throws Exception {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = in.read(buf)) > 0) {
      b.write(buf, 0, n);
    }
    in.close();
    return b.toString("UTF-8");
  }

  private static String stack(Throwable t) {
    StringWriter w = new StringWriter();
    t.printStackTrace(new PrintWriter(w));
    return w.toString().replace('\n', ' ');
  }

  private static String join(String[] a) {
    StringBuilder s = new StringBuilder();
    for (String x : a) {
      if (s.length() > 0) {
        s.append(',');
      }
      s.append(x);
    }
    return s.toString();
  }
}
