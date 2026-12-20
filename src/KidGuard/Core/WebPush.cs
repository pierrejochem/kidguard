using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace KidGuard;

/// One browser/phone subscription. Endpoint is a capability URL: treat as secret, never log or show it in full.
public sealed class PushSub
{
    public string Endpoint { get; set; } = "";
    public string P256dh { get; set; } = "";     // base64url, 65-byte uncompressed P-256 point
    public string Auth { get; set; } = "";       // base64url, 16 bytes
    public string Label { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
}

/// Web Push sender (RFC 8030 + VAPID RFC 8292 + aes128gcm RFC 8291), BCL crypto only. This file does not touch
/// Store/Policy so it can be tested standalone; Notifier does the policy plumbing.
public static class WebPush
{
    public static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[]? FromB64(string s)
    {
        try
        {
            s = s.Replace('-', '+').Replace('_', '/');
            s = s.PadRight((s.Length + 3) / 4 * 4, '=');
            return Convert.FromBase64String(s);
        }
        catch { return null; }
    }

    /// Only these push services are accepted (Apple for iOS, Google/Mozilla for Chrome/Firefox). https, default port, no userinfo.
    public static bool EndpointAllowed(string endpoint)
    {
        if (endpoint.Length > 1024 || !Uri.TryCreate(endpoint, UriKind.Absolute, out var u)) return false;
        if (u.Scheme != "https" || !string.IsNullOrEmpty(u.UserInfo) || !u.IsDefaultPort) return false;
        var h = u.IdnHost.ToLowerInvariant();
        return h == "web.push.apple.com" || h.EndsWith(".push.apple.com", StringComparison.Ordinal)
            || h == "fcm.googleapis.com" || h == "updates.push.services.mozilla.com";
    }

    /// Short stable id of a subscription (SHA-256 prefix of the endpoint): lets the web UI list and remove devices without ever receiving the endpoint back.
    public static string SubId(string endpoint) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(endpoint)))[..12].ToLowerInvariant();

    /// Endpoint on the allow-list, p256dh = 65-byte uncompressed point on the curve, auth = 16 bytes.
    public static bool SubValid(string endpoint, string p256dh, string auth)
    {
        if (!EndpointAllowed(endpoint)) return false;
        var k = FromB64(p256dh); var a = FromB64(auth);
        if (k == null || a == null || k.Length != 65 || k[0] != 4 || a.Length != 16) return false;
        try { using var e = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = Point(k) }); return true; }
        catch { return false; }
    }

    static ECPoint Point(byte[] uncompressed) => new() { X = uncompressed[1..33], Y = uncompressed[33..65] };

    /// New VAPID key pair: private = 32-byte scalar, public = 65-byte uncompressed point (both base64url).
    public static (string Private, string Public) NewVapidKeys()
    {
        using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = k.ExportParameters(true);
        return (B64(p.D!), B64(PublicBytes(p)));
    }

    static byte[] PublicBytes(ECParameters p)
    {
        var b = new byte[65]; b[0] = 4;
        p.Q.X!.CopyTo(b, 1 + 32 - p.Q.X.Length); p.Q.Y!.CopyTo(b, 33 + 32 - p.Q.Y.Length);
        return b;
    }

    /// ES256 JWT (raw r||s signature) for the push service origin.
    public static string VapidJwt(string audience, string subject, string privateB64, string publicB64, DateTimeOffset exp)
    {
        var d = FromB64(privateB64); var pub = FromB64(publicB64);
        if (d == null || pub == null || pub.Length != 65) throw new CryptographicException("bad VAPID key");
        using var k = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = d, Q = Point(pub) });
        var head = B64(Encoding.UTF8.GetBytes("{\"typ\":\"JWT\",\"alg\":\"ES256\"}"));
        var body = B64(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object> { ["aud"] = audience, ["exp"] = exp.ToUnixTimeSeconds(), ["sub"] = subject }));
        var sig = k.SignData(Encoding.ASCII.GetBytes(head + "." + body), HashAlgorithmName.SHA256);   // IEEE P1363 = JWS format
        return head + "." + body + "." + B64(sig);
    }

    /// RFC 8291 aes128gcm body (header + single record). asPrivate/salt are for the test vector; null = fresh random.
    public static byte[] Encrypt(byte[] payload, byte[] uaPublic, byte[] authSecret, ECDiffieHellman? asPrivate = null, byte[]? salt = null)
    {
        if (payload.Length > 3993) throw new ArgumentException("payload too large");
        bool own = asPrivate == null;
        var asKey = asPrivate ?? ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            salt ??= RandomNumberGenerator.GetBytes(16);
            var asPublic = PublicBytes(asKey.ExportParameters(false));
            using var ua = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = Point(uaPublic) });
            var secret = asKey.DeriveRawSecretAgreement(ua.PublicKey);
            var prkKey = HKDF.Extract(HashAlgorithmName.SHA256, secret, authSecret);
            var keyInfo = Encoding.ASCII.GetBytes("WebPush: info\0").Concat(uaPublic).Concat(asPublic).ToArray();
            var ikm = HKDF.Expand(HashAlgorithmName.SHA256, prkKey, 32, keyInfo);
            var prk = HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt);
            var cek = HKDF.Expand(HashAlgorithmName.SHA256, prk, 16, Encoding.ASCII.GetBytes("Content-Encoding: aes128gcm\0"));
            var nonce = HKDF.Expand(HashAlgorithmName.SHA256, prk, 12, Encoding.ASCII.GetBytes("Content-Encoding: nonce\0"));
            var plain = payload.Concat(new byte[] { 2 }).ToArray();   // 0x02 = last-record delimiter
            var ct = new byte[plain.Length]; var tag = new byte[16];
            using (var gcm = new AesGcm(cek, 16)) gcm.Encrypt(nonce, plain, ct, tag);
            var o = new List<byte>(salt);
            o.AddRange(new byte[] { 0, 0, 0x10, 0 });   // record size 4096
            o.Add(65); o.AddRange(asPublic); o.AddRange(ct); o.AddRange(tag);
            return o.ToArray();
        }
        finally { if (own) asKey.Dispose(); }
    }

    /// Sends one push. Returns the HTTP status (0 = network error). 404/410 mean the subscription is gone.
    public static async Task<int> Send(HttpClient http, PushSub sub, byte[] payload, string vapidPriv, string vapidPub,
        string subject, bool urgent, string? topic) =>
        (await SendEx(http, sub, payload, vapidPriv, vapidPub, subject, urgent, topic)).Code;

    /// Like Send, plus the push service's short reason text (Apple: {"reason":"BadJwtToken"}), or the exception type on a network error.
    public static async Task<(int Code, string Reason)> SendEx(HttpClient http, PushSub sub, byte[] payload, string vapidPriv, string vapidPub,
        string subject, bool urgent, string? topic)
    {
        try
        {
            if (!EndpointAllowed(sub.Endpoint)) return (400, "endpoint not allowed");
            var uaPub = FromB64(sub.P256dh); var auth = FromB64(sub.Auth);
            if (uaPub == null || auth == null) return (400, "bad subscription keys");
            var u = new Uri(sub.Endpoint);
            var jwt = VapidJwt(u.GetLeftPart(UriPartial.Authority), subject, vapidPriv, vapidPub, DateTimeOffset.UtcNow.AddHours(12));
            using var req = new HttpRequestMessage(HttpMethod.Post, u) { Content = new ByteArrayContent(Encrypt(payload, uaPub, auth)) };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            req.Content.Headers.ContentEncoding.Add("aes128gcm");
            req.Headers.TryAddWithoutValidation("Authorization", $"vapid t={jwt}, k={vapidPub}");
            req.Headers.TryAddWithoutValidation("TTL", "3600");
            req.Headers.TryAddWithoutValidation("Urgency", urgent ? "high" : "normal");
            if (!string.IsNullOrEmpty(topic)) req.Headers.TryAddWithoutValidation("Topic", topic);
            using var resp = await http.SendAsync(req);
            string reason = "";
            if (!resp.IsSuccessStatusCode)
            {
                try
                {
                    var body = await resp.Content.ReadAsStringAsync();
                    using var d = System.Text.Json.JsonDocument.Parse(body);
                    if (d.RootElement.TryGetProperty("reason", out var rs)) reason = rs.GetString() ?? "";
                }
                catch { }
                if (reason.Length == 0) reason = resp.ReasonPhrase ?? "";
                if (reason.Length > 60) reason = reason[..60];
                reason = new string(reason.Where(ch => char.IsAsciiLetterOrDigit(ch) || ch is ' ' or '-' or '_' or '.').ToArray());
            }
            return ((int)resp.StatusCode, reason);
        }
        catch (Exception e) { return (0, e.GetType().Name); }
    }
}
