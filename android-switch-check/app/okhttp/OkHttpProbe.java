// OkHttp 4.12.0 with its defaults, over the platform's Conscrypt. Built into
// the test app only when the OkHttp jars could be fetched from Maven Central.
package org.howsmyssl.switchcheck;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class OkHttpProbe {
  /** Returns {meta, body}; body is null on failure. */
  public static String[] run(String url) {
    StringBuilder meta = new StringBuilder("engine=OkHttp 4.12.0 defaults (over platform Conscrypt)\n");
    String body = null;
    try {
      OkHttpClient client = new OkHttpClient();
      Request req = new Request.Builder().url(url).build();
      Response resp = client.newCall(req).execute();
      try {
        meta.append("http_status=").append(resp.code()).append('\n');
        meta.append("protocol=").append(resp.protocol()).append('\n');
        if (resp.handshake() != null) {
          meta.append("tls_version=").append(resp.handshake().tlsVersion().javaName()).append('\n');
          meta.append("cipher_suite=").append(resp.handshake().cipherSuite().javaName()).append('\n');
        }
        body = resp.body().string();
      } finally {
        resp.close();
      }
    } catch (Throwable t) {
      meta.append("error=").append(MainActivity.stack(t)).append('\n');
    }
    return new String[] {meta.toString(), body};
  }
}
