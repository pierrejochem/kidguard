using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace KidGuard;

/// Optional phone web UI. Off by default (Policy.WebPort = 0). Own strong password, session tokens,
/// per-IP + global login throttling, command whitelist (no uninstall / PIN / account commands).
/// HTTPS only. Server certificate is signed by the private KidGuard CA (WebCa; phones trust the CA, iOS profile at /ca.mobileconfig),
/// kept in LocalMachine\My and bound to the port with netsh http sslcert.
public static class WebServer
{
    static readonly object G = new();
    static HttpListener? listener;
    static CancellationTokenSource? cts;
    static int lastPort;

    static readonly Dictionary<string, (int N, DateTime Until)> ipFails = new();
    static int globalFails; static DateTime globalSince = DateTime.UtcNow; static DateTime globalUntil = DateTime.MinValue;
    static readonly Dictionary<string, DateTime> tokens = new();   // token -> expiry
    static readonly TimeSpan TokenLife = TimeSpan.FromMinutes(20);

    static readonly HashSet<string> Allowed = new()
        { "grant", "approve", "deny", "limit", "window", "bedtime", "block-app", "unblock-app", "app-limit", "grant-app", "block-site", "unblock-site", "block-preset", "safe-search", "allow-only", "allow-site", "unallow-site", "lock-now", "unlock", "notify", "push-subscribe", "push-unsubscribe", "push-test" };

    public static void Apply()
    {
        lock (G)
        {
            try { cts?.Cancel(); listener?.Close(); } catch { }
            listener = null; cts = null; tokens.Clear();
            int port = Store.P.WebPort;
            if (port <= 0) { Firewall(0); return; }
            if (lastPort > 0 && lastPort != port) Netsh($"http delete sslcert ipport=0.0.0.0:{lastPort}");
            lastPort = port;
            try
            {
                var cert = EnsureCert();
                Netsh($"http delete sslcert ipport=0.0.0.0:{port}");
                if (Netsh($"http add sslcert ipport=0.0.0.0:{port} certhash={cert.Thumbprint} appid={{{AppId}}}") != 0)
                    throw new InvalidOperationException("netsh http add sslcert failed");
                var l = new HttpListener();
                l.Prefixes.Add($"https://+:{port}/");
                l.Start();
                listener = l; cts = new CancellationTokenSource();
                Firewall(port);
                var ct = cts.Token;
                _ = Task.Run(() => Loop(l, ct));
                Store.Log($"Web UI listening on https port {port}, cert SHA-256 {Fingerprint()}");
            }
            catch (Exception e) { Store.Log("ERROR: web UI start failed: " + e.Message); }
        }
    }

    /// Uninstall: stop listener, drop firewall rule, ssl binding and certificate.
    public static void Remove()
    {
        int port = Store.P.WebPort;
        lock (G) { try { cts?.Cancel(); listener?.Close(); } catch { } listener = null; }
        Firewall(0);
        if (port > 0) Netsh($"http delete sslcert ipport=0.0.0.0:{port}");
        try
        {
            using var st = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            st.Open(OpenFlags.ReadWrite);
            foreach (var c in st.Certificates.Find(X509FindType.FindBySubjectName, CertName, false)) st.Remove(c);
        }
        catch { }
        WebCa.Remove();
    }

    /// 'web ca rotate': new CA, so the old server certificate must go; Apply() issues a new one.
    public static void DropServerCert()
    {
        try
        {
            using var st = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            st.Open(OpenFlags.ReadWrite);
            foreach (var c in st.Certificates.Find(X509FindType.FindBySubjectName, CertName, false)) st.Remove(c);
        }
        catch { }
    }

    static void Firewall(int port)
    {
        Netsh("advfirewall firewall delete rule name=\"KidGuard Web\"");
        if (port > 0)
            Netsh($"advfirewall firewall add rule name=\"KidGuard Web\" dir=in action=allow protocol=TCP localport={port} remoteip={RemoteRanges()} profile=any");
    }
    static int Netsh(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("netsh", args) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true });
            p!.StandardOutput.ReadToEnd(); p.WaitForExit(8000);
            return p.ExitCode;
        }
        catch { return -1; }
    }

    /// Client ranges the firewall rule allows: the PC's own subnet, Tailscale, plus the parent-configured CIDRs (`web allow`).
    static string RemoteRanges()
    {
        string[] extra; lock (Store.Gate) extra = Store.P.WebExtraRanges.ToArray();
        return string.Join(",", new[] { "localsubnet", "100.64.0.0/10" }.Concat(extra));
    }

    const string AppId = "6b1f3c52-8d1e-4a57-9a0e-4b6c2f7d9e11";
    const string CertName = "KidGuard Web";

    static X509Certificate2 EnsureCert()
    {
        var dns = new List<string> { "localhost", Environment.MachineName };
        var ips = new List<IPAddress>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork) ips.Add(ua.Address);
        }
        catch { }
        lock (Store.Gate) foreach (var x in Store.P.WebExtraIps) if (IPAddress.TryParse(x, out var xi)) ips.Add(xi);

        using var st = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        st.Open(OpenFlags.ReadWrite);
        var all = st.Certificates.Find(X509FindType.FindBySubjectName, CertName, false).Cast<X509Certificate2>().ToList();
        var caSubject = WebCa.Subject;
        // reuse only a certificate signed by the current CA, valid > 30 days, covering every current IPv4 address
        var ok = all.FirstOrDefault(c => c.HasPrivateKey && c.NotAfter > DateTime.Now.AddDays(30) && c.Issuer == caSubject && CoversIps(c, ips));
        if (ok != null) return ok;
        foreach (var o in all) st.Remove(o);

        var cert = WebCa.IssueServer(CertName, dns, ips);
        st.Add(cert);
        Store.Log("Web UI: issued server certificate " + cert.Thumbprint + " (signed by the KidGuard CA)");
        return cert;
    }

    static bool CoversIps(X509Certificate2 c, List<IPAddress> ips)
    {
        try
        {
            var san = c.Extensions.Cast<X509Extension>().FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");
            if (san == null) return false;
            var text = san.Format(false);
            return ips.All(ip => text.Contains(ip.ToString()));
        }
        catch { return true; }   // cannot tell: keep the working certificate
    }

    /// SHA-256 fingerprint of the web certificate, for checking the browser warning on the phone.
    public static string Fingerprint()
    {
        try
        {
            using var st = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            st.Open(OpenFlags.ReadOnly);
            var c = st.Certificates.Find(X509FindType.FindBySubjectName, CertName, false).Cast<X509Certificate2>().FirstOrDefault();
            return c == null ? "-" : string.Join(":", c.GetCertHash(HashAlgorithmName.SHA256).Select(b => b.ToString("X2")));
        }
        catch { return "-"; }
    }

    static async Task Loop(HttpListener l, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext c;
            try { c = await l.GetContextAsync(); } catch { break; }
            _ = Task.Run(() => Handle(c));
        }
    }

    static void Handle(HttpListenerContext c)
    {
        try
        {
            var path = c.Request.Url?.AbsolutePath ?? "/";
            c.Response.Headers["Cache-Control"] = "no-store";
            c.Response.Headers["X-Frame-Options"] = "DENY";
            c.Response.Headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'; worker-src 'self'; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'";
            if (c.Request.HttpMethod == "GET" && path == "/") { Send(c, 200, "text/html; charset=utf-8", WebUi.Html); return; }
            if (c.Request.HttpMethod == "GET" && Static(c, path)) return;
            if (c.Request.HttpMethod == "GET" && path == "/api/report")
            {
                // same session as the POST api: token in a header, never in the URL
                if (!ValidToken(c.Request.Headers["X-KG-Token"])) { Send(c, 401, "application/json", "{\"ok\":false,\"auth\":false,\"msg\":\"Session expired. Log in again.\"}"); return; }
                int range = c.Request.QueryString["range"] == "30" ? 30 : 7;
                Send(c, 200, "application/json", JsonSerializer.Serialize(new { ok = true, data = Report(range) })); return;
            }
            if (c.Request.HttpMethod == "GET" && path == "/api/push-key")
            {
                // public VAPID key only (needed by pushManager.subscribe); token in a header like /api/report
                if (!ValidToken(c.Request.Headers["X-KG-Token"])) { Send(c, 401, "application/json", "{\"ok\":false,\"auth\":false,\"msg\":\"Session expired. Log in again.\"}"); return; }
                string key; lock (Store.Gate) key = Notifier.PushEnabled ? Store.P.VapidPublic : "";
                Send(c, 200, "application/json", JsonSerializer.Serialize(key.Length == 0 ? new { ok = false, key = "", msg = "Web push is off. Run 'push enable' on the PC." } : new { ok = true, key, msg = "" })); return;
            }
            if (c.Request.HttpMethod == "POST" && path == "/api") { Send(c, 200, "application/json", JsonSerializer.Serialize(Api(c))); return; }
            Send(c, 404, "text/plain", "Not found");
        }
        catch { try { c.Response.Abort(); } catch { } }
    }

    /// Unauthenticated static routes: PWA shell and the public CA certificate. No state, no secrets.
    static bool Static(HttpListenerContext c, string path)
    {
        switch (path)
        {
            case "/manifest.webmanifest": SendBytes(c, 200, "application/manifest+json", Encoding.UTF8.GetBytes(WebPwa.Manifest)); return true;
            case "/sw.js":
                c.Response.Headers["Service-Worker-Allowed"] = "/"; c.Response.Headers["Cache-Control"] = "no-cache";
                SendBytes(c, 200, "text/javascript; charset=utf-8", Encoding.UTF8.GetBytes(WebPwa.ServiceWorker)); return true;
            case "/ca.cer":
                c.Response.Headers["Content-Disposition"] = "attachment; filename=\"kidguard-ca.cer\"";
                SendBytes(c, 200, "application/x-x509-ca-cert", WebCa.Der()); return true;
            case "/ca.mobileconfig":
                c.Response.Headers["Content-Disposition"] = "attachment; filename=\"kidguard-ca.mobileconfig\"";
                SendBytes(c, 200, "application/x-apple-aspen-config", WebCa.MobileConfig()); return true;
        }
        var icon = WebPwa.Icon(path);
        if (icon == null) return false;
        c.Response.Headers["Cache-Control"] = "public, max-age=86400";
        SendBytes(c, 200, "image/png", icon); return true;
    }

    static void Send(HttpListenerContext c, int code, string type, string body) => SendBytes(c, code, type, Encoding.UTF8.GetBytes(body));

    static void SendBytes(HttpListenerContext c, int code, string type, byte[] b)
    {
        c.Response.StatusCode = code; c.Response.ContentType = type; c.Response.ContentLength64 = b.Length;
        c.Response.OutputStream.Write(b, 0, b.Length); c.Response.Close();
    }

    sealed record ApiReq(string? Cmd, string? Password, string? Token, List<string>? Args);

    static object Api(HttpListenerContext c)
    {
        if (c.Request.ContentLength64 is < 0 or > 4096) return new { ok = false, msg = "Bad request" };
        ApiReq? r;
        try { using var rd = new StreamReader(c.Request.InputStream, Encoding.UTF8); r = JsonSerializer.Deserialize<ApiReq>(rd.ReadToEnd(), new JsonSerializerOptions(JsonSerializerDefaults.Web)); }
        catch { return new { ok = false, msg = "Bad request" }; }
        if (r == null) return new { ok = false, msg = "Bad request" };
        var ip = c.Request.RemoteEndPoint?.Address.ToString() ?? "?";

        if (r.Cmd == "login") return Login(ip, r.Password ?? "");
        if (r.Cmd == "change-web-password") return ChangePassword(ip, r);
        if (r.Cmd == "rotate-ca") return RotateCa(ip, r);

        if (!ValidToken(r.Token)) return new { ok = false, auth = false, msg = "Session expired. Log in again." };
        var cmd = (r.Cmd ?? "").ToLowerInvariant();
        if (cmd == "state") return new { ok = true, data = State() };
        if (cmd == "log") return new { ok = true, msg = LogTail() };
        if (!Allowed.Contains(cmd)) return new { ok = false, msg = "Command not available over web." };
        // over web only 'notify test' is allowed; enable/disable/set-url/set-token stay CLI-only
        if (cmd == "notify" && !((r.Args?.Count ?? 0) == 1 && string.Equals(r.Args![0], "test", StringComparison.OrdinalIgnoreCase)))
            return new { ok = false, msg = "Only 'notify test' is available over web." };
        // push-subscribe/-unsubscribe/-test: shape checked here, content validated again in Commands (endpoint allow-list, key lengths)
        if (cmd == "push-subscribe" && (r.Args?.Count ?? 0) is < 3 or > 4) return new { ok = false, msg = "Invalid push subscription." };
        if (cmd == "push-unsubscribe" && (r.Args?.Count ?? 0) != 1) return new { ok = false, msg = "Usage: push-unsubscribe <endpoint|id>" };
        if (cmd == "push-test" && (r.Args?.Count ?? 0) != 0) return new { ok = false, msg = "Usage: push-test" };
        var resp = Commands.ExecuteAuthed(cmd, r.Args ?? new());
        Store.Log($"Web UI: {cmd} from {ip} -> {(resp.Ok ? "ok" : "fail")}");
        return new { ok = resp.Ok, msg = resp.Msg, data = State() };
    }

    /// Password check with the same lockouts as login (per IP and global). Returns null when the password is right,
    /// otherwise the error message. A wrong password counts toward the lockouts.
    static string? CheckPassword(string ip, string pw)
    {
        lock (G)
        {
            var now = DateTime.UtcNow;
            if (now < globalUntil) return "Login temporarily disabled (too many failures).";
            if (ipFails.TryGetValue(ip, out var f) && now < f.Until) return "Too many attempts. Try later.";
        }
        bool good; lock (Store.Gate) good = Store.VerifyWebPassword(pw);
        lock (G)
        {
            var now = DateTime.UtcNow;
            if (good) { ipFails.Remove(ip); return null; }
            ipFails.TryGetValue(ip, out var cur);
            int n = cur.N + 1;
            ipFails[ip] = n >= 5 ? (0, now.AddMinutes(15)) : (n, DateTime.MinValue);
            if (now - globalSince > TimeSpan.FromHours(1)) { globalFails = 0; globalSince = now; }
            if (++globalFails >= 20) { globalUntil = now.AddMinutes(15); globalFails = 0; Store.Log("TAMPER?: 20 wrong web passwords - web login locked 15 min"); }
            Store.Log($"WARN: wrong web password from {ip}");
            Thread.Sleep(1000);
            return "Wrong password.";
        }
    }

    static object Login(string ip, string pw)
    {
        var err = CheckPassword(ip, pw);
        if (err != null) return new { ok = false, msg = err };
        lock (G)
        {
            var now = DateTime.UtcNow;
            foreach (var k in tokens.Where(t => t.Value < now).Select(t => t.Key).ToList()) tokens.Remove(k);
            var tok = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            tokens[tok] = now + TokenLife;
            Store.Log($"Web UI login from {ip}");
            Notifier.Enqueue("weblogin", Store.P.Children.FirstOrDefault() ?? "-", "Web UI login", "low", "key");
            return new { ok = true, token = tok };
        }
    }

    /// Create a new CA from a logged-in session (the CA exists from the first web start; this replaces it). Needs the current
    /// password again. Phones that trusted the old CA must install the new profile; all sessions end and the listener restarts.
    static object RotateCa(string ip, ApiReq r)
    {
        if (!ValidToken(r.Token)) return new { ok = false, auth = false, msg = "Session expired. Log in again." };
        if ((r.Args?.Count ?? 0) != 1) return new { ok = false, msg = "Enter the current password." };
        var err = CheckPassword(ip, r.Args![0]);
        if (err != null) return new { ok = false, msg = err == "Wrong password." ? "Current password is wrong." : err };
        lock (Store.Gate) { WebCa.Rotate(); DropServerCert(); Store.Log($"Web CA rotated from the web UI ({ip})"); }
        Notifier.Enqueue("webca", Store.P.Children.FirstOrDefault() ?? "-", "Web CA replaced", "high", "key", force: true);
        _ = Task.Run(async () => { await Task.Delay(1500); Apply(); });   // after this response is sent: Apply restarts the listener
        return new { ok = true, msg = "New CA created. Remove the old KidGuard profile on the phone, then install the new one.", relogin = true };
    }

    /// Change the web password from a logged-in session. Needs the current password again (a stolen session token is not enough),
    /// the same strength rules as the CLI, and ends every session afterwards (the phone logs in again with the new one).
    static object ChangePassword(string ip, ApiReq r)
    {
        if (!ValidToken(r.Token)) return new { ok = false, auth = false, msg = "Session expired. Log in again." };
        if ((r.Args?.Count ?? 0) != 2) return new { ok = false, msg = "Enter the current and the new password." };
        string cur = r.Args![0], neu = r.Args[1];
        var err = CheckPassword(ip, cur);
        if (err != null) return new { ok = false, msg = err == "Wrong password." ? "Current password is wrong." : err };
        if (!Store.WebPasswordStrongEnough(neu)) return new { ok = false, msg = "New password needs 12+ chars with at least 3 of: lower, upper, digit, symbol." };
        if (neu == cur) return new { ok = false, msg = "The new password must differ from the current one." };
        lock (Store.Gate) { Store.SetWebPassword(neu); Store.SavePolicy(); Store.Log($"Web password changed from the web UI ({ip})"); }
        lock (G) tokens.Clear();
        Notifier.Enqueue("webpw", Store.P.Children.FirstOrDefault() ?? "-", "Web password changed", "high", "key", force: true);
        return new { ok = true, msg = "Password changed. Log in again.", relogin = true };
    }

    static bool ValidToken(string? t)
    {
        if (string.IsNullOrEmpty(t)) return false;
        lock (G)
        {
            if (!tokens.TryGetValue(t, out var exp) || exp < DateTime.UtcNow) { tokens.Remove(t); return false; }
            tokens[t] = DateTime.UtcNow + TokenLife;
            return true;
        }
    }

    static string LogTail()
    {
        try { return string.Join("\n", File.ReadAllLines(Store.LogFile).TakeLast(40)); } catch { return ""; }
    }

    static object AppRows(Policy P, UsageState U) => P.AppLimits.OrderBy(k => k.Key).Select(k =>
    {
        U.AppSeconds.TryGetValue(k.Key, out var used);
        var lim = Store.AppLimitToday(k.Key, DateTime.Now);
        return new { exe = k.Key, usedMin = Math.Round(used / 60), limitMin = lim, keys = k.Value };
    }).ToList();

    /// Usage report: minutes and app names only (exactly what 'usage' shows the child).
    static object Report(int range)
    {
        lock (Store.Gate)
        {
            var r = Store.HistoryRange(range);
            var days = r.Select(x => new
            {
                date = x.Date, dow = x.Day.ToString("ddd", System.Globalization.CultureInfo.InvariantCulture),
                usedMin = Math.Round((x.Usage?.Seconds ?? 0) / 60), grantedMin = x.Usage?.GrantedMinutes ?? 0,
                limitMin = Store.LimitFor(x.Day), locks = x.Usage?.LockCount ?? 0, requests = x.Usage?.RequestCount ?? 0
            }).ToList();
            return new
            {
                range, days,
                avgMin = Math.Round(days.Average(d => d.usedMin)),
                overLimit = days.Count(d => d.limitMin != null && d.usedMin > d.limitMin + d.grantedMin),
                apps = Commands.TopApps(r.Select(x => x.Usage), 5).Select(a => new { exe = a.Key, min = Math.Round(a.Value / 60) }).ToList(),
                note = Commands.UsageNotice
            };
        }
    }

    static object State()
    {
        lock (Store.Gate)
        {
            var P = Store.P; var U = Store.U;
            var (ok, rem, why) = Store.Evaluate(DateTime.Now);
            List<string> ev;
            try { ev = File.ReadAllLines(Store.LogFile).Where(l => l.Contains("TAMPER") || l.Contains("WARN")).TakeLast(5).ToList(); } catch { ev = new(); }
            Store.ExpireRequests();
            var pend = Store.Requests.Where(r => r.Status == "pending")
                .Select(r => new { id = r.Id, child = r.Child, minutes = r.Minutes, reason = r.Reason, at = r.CreatedUtc.ToLocalTime().ToString("HH:mm") }).ToList();
            return new
            {
                locked = P.Locked, allowed = ok, remainingMin = rem == double.MaxValue ? (double?)null : Math.Round(rem / 60),
                reason = why, usedMin = Math.Round(U.UsedSeconds / 60), grantedMin = U.GrantedMinutes,
                children = P.Children, daily = P.DailyMinutes, windows = P.Windows,
                apps = P.BlockedApps, appLimits = AppRows(P, U), sites = P.BlockedSites, presets = P.Presets, safeSearch = P.SafeSearch, allowOnly = P.AllowOnly, allowedSites = P.AllowedSites, events = ev,
                pending = pend.Count, requests = pend, notifications = Notifier.Enabled, pushOn = Notifier.PushEnabled, ca = new { fp = WebCa.Fingerprint(), expires = WebCa.Expires() },
                devices = P.PushSubs.Select(s => new { id = WebPush.SubId(s.Endpoint), label = s.Label.Length > 0 ? s.Label : "device", since = s.CreatedUtc.ToLocalTime().ToString("yyyy-MM-dd") }).ToList()
            };
        }
    }
}
