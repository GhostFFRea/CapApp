# Luffy Capture

Native Android app (Kotlin, Jetpack Compose) that sends all phone traffic through an upstream proxy
(so websites see the proxy's country) while capturing and inspecting it: TCP/UDP/DNS packets,
HTTP and HTTPS requests/responses, saved to `/storage/emulated/0/luffy-capture/`.

## Get the APK (GitHub Actions)
1. Create a GitHub repository and push this whole folder to the `main` branch.
2. Open the **Actions** tab, then the run named **Android CI**. When it finishes, download the
   artifacts `app-debug` and `app-release` (each contains the APK).
3. Optional signed release: add repository secrets `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`,
   `KEY_ALIAS`, `KEY_PASSWORD`. Without them the release APK is signed with the debug key
   (still installable) and the log says so.

The workflow installs Gradle 8.9 itself, so no Gradle wrapper jar is needed in the repo.

## First use
1. **Proxies** tab: paste proxies (`ip:port`, `user:pass@ip:port`, `socks5://...`), tap **Test all**, pick one.
2. **Settings** tab: tap *Create / export certificate*, then install
   `/storage/emulated/0/Download/Luffy/luffy-capture-ca.crt` as a **CA certificate**
   (Settings > Security > Encryption & credentials > Install a certificate).
3. **Home**: allow storage access, tap **Connect & Capture**, use your apps, come back and inspect.
4. Set Android *Private DNS* to Off or Automatic.

## How it works
`VpnService` is used only as a local tap. Packets from the tun interface go through a userspace TCP
stack (`net/TcpSession`), then a new connection is opened through the proxy (`proxy/ProxyClient`:
HTTP CONNECT, HTTPS, SOCKS4, SOCKS5, with/without auth). DNS is answered over DNS-over-HTTPS sent
through the proxy. For HTTPS, `net/SessionRunner` opens real TLS to the server and presents the app a
certificate signed by the app's own CA (`cert/CaManager`, private key encrypted with Android Keystore).
HTTP/1.1 is parsed by `net/HttpParser` into transactions shown in the HTTPS tab.

## Limits (by design, honest)
- Free proxies are slow, die often and can read unencrypted traffic.
- UDP/QUIC is blocked (apps fall back to TCP); IPv6 is blocked so nothing bypasses the proxy.
- Apps that pin certificates or ignore user CAs show as "TLS not decrypted" with metadata only.
  Pinning is not bypassed. Once an app rejects the certificate, that host is passed through untouched.
- WebSocket frames are not decoded. HTTP/2 is avoided by negotiating HTTP/1.1.
- Brotli (`br`) bodies are shown undecoded.
- The proxy's own certificate (HTTPS-type proxies) is not verified; website certificates always are.
- No Room database: live lists are bounded in-memory buffers (20k packets, 3k requests); everything is
  also written to disk per session.

## Storage layout
```
luffy-capture/
  sessions/<id>/ session.json packets.pcapng connections.json web.har events.log
  web/<id>/      <n>.json   (HTTP and HTTPS together)
  tcp/<id>/      <n>.json   (TCP streams)
  exports/ pcap pcapng har json txt
  certificates/public/
```
Without the all-files permission the same layout is created in the app's own external folder.

## Dependencies
AndroidX (core, activity-compose, lifecycle), Jetpack Compose BOM 2024.09.02 (material3, icons-core),
kotlinx-coroutines-android. Certificates are built with a small built-in DER encoder (`cert/Der.kt`);
no Bouncy Castle, no VPN protocol libraries.
