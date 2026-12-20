using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace KidGuard;

public sealed record Notification(string Title, string Body, string Priority, string Tags);

/// Parent push notifications over ntfy (plain HTTP POST, BCL only) and/or Web Push (Core/WebPush.cs). Callers only enqueue (TryWrite, never blocks);
/// one background task sends with a timeout and retries. Payloads carry event type, child account name and times only:
/// never site names, file paths or content. The child is told notifications exist (status text + logon notice).
/// Blind spot: a stopped service sends nothing.
public static class Notifier
{
    public const string DefaultUrl = "https://ntfy.sh";
    static readonly Channel<Notification> Q = Channel.CreateBounded<Notification>(
        new BoundedChannelOptions(50) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    static readonly Dictionary<string, DateTime> last = new();   // kind|child -> last enqueue (UTC)
    static readonly TimeSpan MinGap = TimeSpan.FromMinutes(10);
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    static readonly object startLock = new();
    static bool started;

    public static bool NtfyEnabled => !string.IsNullOrEmpty(Store.P.NotifyTopic);
    public static bool PushEnabled => !string.IsNullOrEmpty(Store.P.VapidPrivate);
    public static bool Enabled => NtfyEnabled || PushEnabled;

    /// Line for the child-visible notices.
    public static string? NoticeLine => Enabled ? "Parents get notifications about tamper attempts, requests and limits." : null;

    public static string NewTopic() => "kg-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// kind: tamper | request | limit | weblogin. Same kind+child is sent at most once per 10 minutes.
    public static void Enqueue(string kind, string child, string body, string priority = "default", string tags = "", bool force = false)
    {
        try
        {
            if (!Enabled) return;
            var key = kind + "|" + child.ToLowerInvariant();
            lock (last)
            {
                var now = DateTime.UtcNow;
                if (!force && last.TryGetValue(key, out var t) && now - t < MinGap) return;
                last[key] = now;
            }
            Start();
            Q.Writer.TryWrite(new Notification("KidGuard: " + kind, $"{body} ({DateTime.Now:HH:mm}, {child})", priority, tags));
        }
        catch { }
    }

    public static void Test() => Enqueue("test", Store.P.Children.FirstOrDefault() ?? "-", "Test notification", "default", "white_check_mark", force: true);

    static void Start()
    {
        lock (startLock)
        {
            if (started) return;
            started = true;
            _ = Task.Run(Drain);
        }
    }

    static async Task Drain()
    {
        await foreach (var n in Q.Reader.ReadAllAsync())
        {
            string url, topic, token, vPriv, vPub; PushSub[] subs; int pending;
            lock (Store.Gate)
            {
                url = Store.P.NotifyUrl; topic = Store.P.NotifyTopic; token = Store.P.NotifyToken;
                vPriv = Store.P.VapidPrivate; vPub = Store.P.VapidPublic; subs = Store.P.PushSubs.ToArray();
                pending = Store.Requests.Count(r => r.Status == "pending");   // badge number
            }
            if (!string.IsNullOrEmpty(topic)) await SendNtfy(n, url, topic, token);
            if (vPriv.Length > 0 && subs.Length > 0) await SendWebPush(n, vPriv, vPub, subs, pending);
        }
    }

    static async Task SendNtfy(Notification n, string url, string topic, string token)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url.TrimEnd('/') + "/" + Uri.EscapeDataString(topic))
                { Content = new StringContent(n.Body, Encoding.UTF8) };
                req.Headers.TryAddWithoutValidation("Title", n.Title);
                req.Headers.TryAddWithoutValidation("Priority", n.Priority);
                if (n.Tags.Length > 0) req.Headers.TryAddWithoutValidation("Tags", n.Tags);
                if (!string.IsNullOrEmpty(token)) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var resp = await Http.SendAsync(req);
                if (resp.IsSuccessStatusCode) break;
            }
            catch { }
            if (attempt < 2) await Task.Delay(TimeSpan.FromSeconds(2 << attempt));
        }
    }

    /// Payload {title, body, badge}: same text as ntfy (event type, child, time) plus the pending request count.
    static async Task SendWebPush(Notification n, string vPriv, string vPub, PushSub[] subs, int pending)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new { title = n.Title, body = n.Body, badge = pending });
        var host = new string(Environment.MachineName.ToLowerInvariant().Where(c => char.IsAsciiLetterOrDigit(c) || c == '-').ToArray());
        var subject = "https://" + (host.Length > 0 ? host : "kidguard") + ".local";   // VAPID contact URL, never contacted
        bool urgent = n.Priority is "high" or "urgent";
        string? topic = urgent ? null : WebPush.B64(SHA256.HashData(Encoding.UTF8.GetBytes(n.Title)))[..22];   // collapse repeats of low-priority kinds
        foreach (var sub in subs)
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                var (code, reason) = await WebPush.SendEx(Http, sub, payload, vPriv, vPub, subject, urgent, topic);
                // log status only (host + code + reason): never the endpoint path, keys or payload
                lock (Store.Gate) Store.Log($"Web push to {new Uri(sub.Endpoint).Host}: HTTP {code}{(reason.Length > 0 ? " " + reason : "")} ({n.Title}, try {attempt + 1})");
                if (code is >= 200 and < 300) break;
                if (code is 404 or 410)
                {
                    lock (Store.Gate)
                        if (Store.P.PushSubs.RemoveAll(s => s.Endpoint == sub.Endpoint) > 0)
                        { Store.SavePolicy(); Store.Log("Push subscription expired and was removed"); }
                    break;
                }
                if (code is >= 400 and < 500 and not 429) break;   // our request is wrong, retrying will not help
                if (attempt < 2) await Task.Delay(TimeSpan.FromSeconds(2 << attempt));
            }
        }
    }
}
