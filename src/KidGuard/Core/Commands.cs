using System.Text;

namespace KidGuard;

public static class Commands
{
    static int fails;
    static DateTime lockUntil = DateTime.MinValue;

    static readonly string[] DefaultBlockedApps =
    {
        "tor.exe", "psiphon3.exe", "ultrasurf.exe", "openvpn.exe", "protonvpn.exe", "nordvpn.exe",
        "expressvpn.exe", "windscribe.exe", "regedit.exe", "procexp.exe", "procexp64.exe",
        "processhacker.exe", "rufus.exe"
    };
    public static List<string> Defaults() => DefaultBlockedApps.ToList();

    public static Response Execute(Request r)
    {
        lock (Store.Gate)
        {
            var cmd = (r.Cmd ?? "").ToLowerInvariant();
            if (cmd != "status" && cmd != "requests" && cmd != "usage")
            {
                if (DateTime.UtcNow < lockUntil)
                    return new(false, $"Too many wrong PINs. Locked until {lockUntil.ToLocalTime():HH:mm:ss}.");
                if (!Store.VerifyPin(r.Pin ?? ""))
                {
                    fails++;
                    Store.Log($"WARN: wrong PIN for '{cmd}' (attempt {fails})");
                    if (fails >= 5) { lockUntil = DateTime.UtcNow.AddMinutes(15); fails = 0; Store.Log("TAMPER?: 5 wrong PINs - commands locked 15 min"); }
                    return new(false, "Wrong PIN.");
                }
                fails = 0;
            }
            var a = r.Args ?? new();
            try { return Run(cmd, a); }
            catch (Exception e) { return new(false, "Error: " + e.Message); }
        }
    }

    /// Caller already authenticated (web UI password). Never exposes account/PIN/uninstall commands.
    public static Response ExecuteAuthed(string cmd, List<string> a)
    {
        // web may only send a test notification, never change the notification settings
        if (cmd.ToLowerInvariant() == "notify" && (a.Count != 1 || a[0] != "test")) return new(false, "Only 'notify test' is available over web.");
        // push keys/devices are parent-CLI only
        if (cmd.ToLowerInvariant() == "push") return new(false, "Not available over web.");
        lock (Store.Gate)
        {
            try
            {
                var lc = cmd.ToLowerInvariant();
                if (lc is "push-subscribe" or "push-unsubscribe" or "push-test") return WebPushCmd(lc, a);
                return Run(lc, a);
            }
            catch (Exception e) { return new(false, "Error: " + e.Message); }
        }
    }

    /// Web-only push commands (caller holds Store.Gate). Enable/disable/keys stay CLI-only; args are validated here.
    static Response WebPushCmd(string cmd, List<string> a)
    {
        var P = Store.P;
        if (!Notifier.PushEnabled) return new(false, "Web push is off. Run 'push enable' on the PC.");
        switch (cmd)
        {
            case "push-subscribe":
            {
                if (a.Count is < 3 or > 4 || !WebPush.SubValid(a[0], a[1], a[2])) return new(false, "Invalid push subscription.");
                var label = a.Count == 4 ? new string(a[3].Where(c => c >= 32 && c != 127 && c != '<' && c != '>').Take(40).ToArray()).Trim() : "";
                P.PushSubs.RemoveAll(s => s.Endpoint == a[0]);
                if (P.PushSubs.Count >= 10) return new(false, "Too many devices (max 10). Remove one first.");
                P.PushSubs.Add(new PushSub { Endpoint = a[0], P256dh = a[1], Auth = a[2], Label = label, CreatedUtc = DateTime.UtcNow });
                Store.SavePolicy(); Store.Log("Web push: device subscribed (" + (label.Length > 0 ? label : "device") + ")");
                return new(true, "Device subscribed.");
            }
            case "push-unsubscribe":
            {
                // arg = endpoint (own device) or the short id from the device list
                if (a.Count != 1 || a[0].Length is 0 or > 1024) return new(false, "Usage: push-unsubscribe <endpoint|id>");
                int n = P.PushSubs.RemoveAll(s => s.Endpoint == a[0] || WebPush.SubId(s.Endpoint) == a[0]);
                if (n == 0) return new(false, "Device not found.");
                Store.SavePolicy(); Store.Log("Web push: device removed");
                return new(true, "Device removed.");
            }
            default: // push-test
                if (a.Count != 0) return new(false, "Usage: push-test");
                if (P.PushSubs.Count == 0) return new(false, "No devices subscribed.");
                Notifier.Test();
                return new(true, "Test notification queued.");
        }
    }

    static Response Run(string cmd, List<string> a)
    {
        var P = Store.P;
        switch (cmd)
        {
            case "status": return new(true, Status());

            case "grant":
                if (a.Count < 1 || !int.TryParse(a[0], out int g) || g < 1 || g > 600) return new(false, "Usage: grant <1-600 minutes>");
                return Grant(g);

            case "requests":
            {
                Store.ExpireRequests();
                var l = Store.Requests.OrderByDescending(x => x.Id).Take(15).ToList();
                return new(true, l.Count == 0 ? "No requests." : string.Join(Environment.NewLine,
                    l.Select(x => $"#{x.Id} {x.CreatedUtc.ToLocalTime():yyyy-MM-dd HH:mm} {x.Child} +{x.Minutes} min [{x.Status}]")));
            }
            case "approve":
            {
                if (a.Count < 1 || !int.TryParse(a[0], out int aid)) return new(false, "Usage: approve <id> [minutes 1-600]");
                int? am = null;
                if (a.Count > 1) { if (!int.TryParse(a[1], out int t) || t < 1 || t > 600) return new(false, "Minutes must be 1-600."); am = t; }
                var (req, err) = Store.Decide(aid, true);
                if (req == null) return new(false, err);
                int mins = am ?? req.Minutes;
                Store.Log($"APPROVE: request #{req.Id} from {req.Child}, +{mins} min");
                Grant(mins);
                Enforcer.NotifyChild(req.Child, $"A parent approved your request: +{mins} minutes.");
                return new(true, $"Request #{req.Id} approved: +{mins} minutes.");
            }
            case "deny":
            {
                if (a.Count < 1 || !int.TryParse(a[0], out int did)) return new(false, "Usage: deny <id>");
                var (req, err) = Store.Decide(did, false);
                if (req == null) return new(false, err);
                Store.Log($"DENY: request #{req.Id} from {req.Child}");
                Enforcer.NotifyChild(req.Child, "A parent denied your request for more time.");
                return new(true, $"Request #{req.Id} denied.");
            }

            case "limit":
                if (a.Count < 2 || !Rules.Keys.Contains(a[0])) return new(false, "Usage: limit <default|weekday|weekend|mon..sun> <minutes|none|clear>");
                if (a[1] == "clear") P.DailyMinutes.Remove(a[0]);
                else if (a[1] == "none") P.DailyMinutes[a[0]] = -1;
                else if (int.TryParse(a[1], out int m) && m is >= 0 and <= 1440) P.DailyMinutes[a[0]] = m;
                else return new(false, "Minutes must be 0-1440, 'none' or 'clear'.");
                return Saved();

            case "window":
                if (a.Count < 2 || !Rules.Keys.Contains(a[0])) return new(false, "Usage: window <key> <HH:mm-HH:mm|none|clear>");
                if (a[1] == "clear") P.Windows.Remove(a[0]);
                else if (a[1] == "none") P.Windows[a[0]] = "none";
                else if (Rules.TryParseWindow(a[1], out _, out _)) P.Windows[a[0]] = a[1];
                else return new(false, "Window must look like 07:00-20:30 or 22:00-06:00 (overnight ok; start and end must differ).");
                return Saved();

            case "bedtime":
                if (a.Count < 2 || !Rules.Keys.Contains(a[0])) return new(false, "Usage: bedtime <key> <HH:mm-HH:mm> (e.g. 21:00-07:00)");
                if (!Rules.TryParseWindow(a[1], out var bs, out var be)) return new(false, "Bedtime must look like 21:00-07:00 (start and end must differ).");
                P.Windows[a[0]] = $"{be:hh\\:mm}-{bs:hh\\:mm}";   // allowed window = inverse of bedtime
                return Saved();

            case "block-app":
                if (a.Count < 1 || !Rules.ExeRx.IsMatch(a[0])) return new(false, "Usage: block-app <name.exe>");
                if (!P.BlockedApps.Contains(a[0], StringComparer.OrdinalIgnoreCase)) P.BlockedApps.Add(a[0].ToLowerInvariant());
                return Saved();
            case "unblock-app":
                if (a.Count < 1) return new(false, "Usage: unblock-app <name.exe>");
                P.BlockedApps.RemoveAll(x => x.Equals(a[0], StringComparison.OrdinalIgnoreCase));
                return Saved();

            case "app-limit":
                if (a.Count < 3 || !Rules.ExeRx.IsMatch(a[0]) || !Rules.Keys.Contains(a[1])) return new(false, "Usage: app-limit <name.exe> <default|weekday|weekend|mon..sun> <minutes|none|off>");
            {
                var exe = a[0].ToLowerInvariant();
                if (a[2] == "off")
                {
                    if (P.AppLimits.TryGetValue(exe, out var om)) { om.Remove(a[1]); if (om.Count == 0) P.AppLimits.Remove(exe); }
                }
                else
                {
                    int am2 = -1;
                    if (a[2] != "none" && !(int.TryParse(a[2], out am2) && am2 is >= 0 and <= 1440)) return new(false, "Minutes must be 0-1440, 'none' or 'off'.");
                    if (!P.AppLimits.TryGetValue(exe, out var m2)) P.AppLimits[exe] = m2 = new();
                    m2[a[1]] = am2;
                }
                return Saved();
            }
            case "app-limit-list":
                return new(true, AppLimitText());
            case "grant-app":
                if (a.Count < 2 || !Rules.ExeRx.IsMatch(a[0]) || !int.TryParse(a[1], out int ga) || ga < 1 || ga > 600) return new(false, "Usage: grant-app <name.exe> <1-600 minutes>");
            {
                var exe = a[0].ToLowerInvariant();
                Store.U.AppGranted[exe] = (Store.U.AppGranted.TryGetValue(exe, out var og) ? og : 0) + ga;
                Store.SaveUsage(); Enforcer.ResetWarnings();
                Store.Log($"Parent granted +{ga} min of {exe} today");
                return new(true, $"Granted +{ga} minutes of {exe} for today.");
            }

            case "block-site":
                if (a.Count < 1 || !Rules.DomainRx.IsMatch(a[0].ToLowerInvariant())) return new(false, "Usage: block-site <example.com>");
                var d = a[0].ToLowerInvariant();
                if (!P.BlockedSites.Contains(d)) P.BlockedSites.Add(d);
                return Saved();
            case "unblock-site":
                if (a.Count < 1) return new(false, "Usage: unblock-site <example.com>");
                P.BlockedSites.RemoveAll(x => x.Equals(a[0], StringComparison.OrdinalIgnoreCase));
                return Saved();

            case "block-preset":
            {
                var pn = a.Count > 0 ? a[0].ToLowerInvariant() : "";
                if (a.Count < 2 || !Presets.Names.Contains(pn) || (a[1] != "on" && a[1] != "off")) return new(false, "Usage: block-preset <ai|adult> <on|off>");
                P.Presets.RemoveAll(x => x == pn);
                if (a[1] == "on") P.Presets.Add(pn);
                return Saved();
            }
            case "safe-search":
                if (a.Count < 1 || (a[0] != "on" && a[0] != "off")) return new(false, "Usage: safe-search <on|off>");
                P.SafeSearch = a[0] == "on";
                return Saved();
            case "allow-only":
                if (a.Count < 1 || (a[0] != "on" && a[0] != "off")) return new(false, "Usage: allow-only <on|off>");
                P.AllowOnly = a[0] == "on";
                Saved();
                return new(true, P.AllowOnly && P.AllowedSites.Count == 0 ? "OK. Allow-list is empty: Edge/Chrome open no sites until you run allow-site." : "OK.");
            case "allow-site":
                if (a.Count < 1 || !Rules.DomainRx.IsMatch(a[0].ToLowerInvariant())) return new(false, "Usage: allow-site <example.com>");
                var ad = a[0].ToLowerInvariant();
                if (!P.AllowedSites.Contains(ad)) P.AllowedSites.Add(ad);
                return Saved();
            case "unallow-site":
                if (a.Count < 1) return new(false, "Usage: unallow-site <example.com>");
                P.AllowedSites.RemoveAll(x => x.Equals(a[0], StringComparison.OrdinalIgnoreCase));
                return Saved();

            case "add-child":
            {
                if (a.Count < 1) return new(false, "Usage: add-child <account>");
                var sid = Native.SidOf(a[0]);
                if (sid == null) return new(false, "Account not found.");
                if (!P.Children.Contains(a[0], StringComparer.OrdinalIgnoreCase)) P.Children.Add(a[0]);
                P.AllowedAdminSids.RemoveAll(x => x == sid.Value);
                return Saved();
            }
            case "remove-child":
                if (a.Count < 1) return new(false, "Usage: remove-child <account>");
                P.Children.RemoveAll(x => x.Equals(a[0], StringComparison.OrdinalIgnoreCase));
                return Saved();

            case "allow-admin":
            {
                if (a.Count < 1) return new(false, "Usage: allow-admin <account>");
                var sid = Native.SidOf(a[0]);
                if (sid == null) return new(false, "Account not found.");
                if (!P.AllowedAdminSids.Contains(sid.Value)) P.AllowedAdminSids.Add(sid.Value);
                return Saved();
            }

            case "lock-now":
                P.Locked = true; Store.SavePolicy(); Store.Log("Parent locked the computer");
                return new(true, "Locked until you run 'unlock'.");
            case "unlock":
                P.Locked = false; Store.SavePolicy(); Enforcer.ResetWarnings(); Store.Log("Parent unlocked the computer");
                return new(true, "Unlocked.");

            case "usage":
            {
                int days = 7;
                if (a.Count > 0 && (!int.TryParse(a[0], out days) || days < 1 || days > Store.HistoryDays)) return new(false, $"Usage: usage [days 1-{Store.HistoryDays}]");
                return new(true, UsageText(days));
            }
            case "usage-clear":
                Store.ClearHistory(); Store.Log("Usage history cleared by parent");
                return new(true, "Usage history cleared.");

            case "log":
            {
                int n = a.Count > 0 && int.TryParse(a[0], out var x) ? x : 30;
                var lines = File.Exists(Store.LogFile) ? File.ReadAllLines(Store.LogFile) : Array.Empty<string>();
                return new(true, string.Join(Environment.NewLine, lines.TakeLast(n)));
            }

            case "web":
                if (a.Count < 1) return new(false, "Usage: web <port 1024-65535|off|info|allow <cidr|clear>|san <ipv4|clear>|ca [rotate]>");
                if (a[0] == "info")
                    return new(true, (P.WebPort == 0 ? "Web UI off." : $"https://<pc-ip>:{P.WebPort}\nServer certificate SHA-256: {WebServer.Fingerprint()}\niPhone CA profile: https://<pc-ip>:{P.WebPort}/ca.mobileconfig (CA certificate: /ca.cer)")
                        + $"\nCA SHA-256: {WebCa.Fingerprint()} (expires {WebCa.Expires()})");
                if (a[0] == "ca")
                {
                    bool rot = a.Count > 1 && a[1].ToLowerInvariant() == "rotate";
                    if (a.Count > 1 && !rot) return new(false, "Usage: web ca [rotate]");
                    if (rot) { WebCa.Rotate(); WebServer.DropServerCert(); Store.Log("Web CA rotated"); }
                    else WebCa.Ensure();
                    if (P.WebPort > 0) WebServer.Apply();
                    var url = P.WebPort > 0 ? $"https://<pc-ip>:{P.WebPort}/ca.mobileconfig" : "(enable the web UI first: web <port>)";
                    return new(true, (rot ? "New CA created. Remove the old KidGuard profile from the phone and install this one.\n" : "")
                        + $"CA SHA-256: {WebCa.Fingerprint()} (expires {WebCa.Expires()})\niPhone profile: {url}\n"
                        + "On the iPhone: open the link in Safari, allow the profile download, install it under Settings > Profile Downloaded,\n"
                        + "then enable it under Settings > General > About > Certificate Trust Settings.\n"
                        + "The CA key never leaves this PC. Remove the profile from the phone if the PC is retired.");
                }
                if (a[0] == "allow")
                {
                    if (a.Count != 2) return new(false, "Usage: web allow <a.b.c.d/nn|clear>   (extra client network for the web UI firewall rule; the PC's own subnet and Tailscale are always allowed)");
                    if (a[1].ToLowerInvariant() == "clear") P.WebExtraRanges.Clear();
                    else
                    {
                        var parts = a[1].Split('/');
                        if (parts.Length != 2 || !System.Net.IPAddress.TryParse(parts[0], out var rip) || rip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
                            || !int.TryParse(parts[1], out int bits) || bits is < 8 or > 32) return new(false, "Use an IPv4 network like 192.168.1.0/24 (prefix 8-32).");
                        var norm = rip + "/" + bits;
                        if (!P.WebExtraRanges.Contains(norm) && P.WebExtraRanges.Count >= 5) return new(false, "At most 5 extra networks.");
                        if (!P.WebExtraRanges.Contains(norm)) P.WebExtraRanges.Add(norm);
                    }
                    Store.SavePolicy(); Store.Log("Web UI extra networks: " + (P.WebExtraRanges.Count == 0 ? "none" : string.Join(", ", P.WebExtraRanges)));
                    if (P.WebPort > 0) WebServer.Apply();
                    return new(true, "Extra networks: " + (P.WebExtraRanges.Count == 0 ? "none" : string.Join(", ", P.WebExtraRanges)) + ".");
                }
                if (a[0] == "san")
                {
                    if (a.Count != 2) return new(false, "Usage: web san <ipv4|clear>   (extra address for the web certificate, e.g. a forwarded host address)");
                    if (a[1].ToLowerInvariant() == "clear") P.WebExtraIps.Clear();
                    else
                    {
                        if (!System.Net.IPAddress.TryParse(a[1], out var xip) || xip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return new(false, "Not an IPv4 address.");
                        if (!P.WebExtraIps.Contains(xip.ToString()) && P.WebExtraIps.Count >= 5) return new(false, "At most 5 extra addresses.");
                        if (!P.WebExtraIps.Contains(xip.ToString())) P.WebExtraIps.Add(xip.ToString());
                    }
                    Store.SavePolicy(); Store.Log("Web certificate extra addresses: " + (P.WebExtraIps.Count == 0 ? "none" : string.Join(", ", P.WebExtraIps)));
                    if (P.WebPort > 0) WebServer.Apply();
                    return new(true, "Certificate extra addresses: " + (P.WebExtraIps.Count == 0 ? "none" : string.Join(", ", P.WebExtraIps)) + ". The certificate is reissued if needed.");
                }
                if (a[0] == "off") { P.WebPort = 0; Store.SavePolicy(); WebServer.Apply(); Store.Log("Web UI disabled"); return new(true, "Web UI off."); }
                if (!int.TryParse(a[0], out int wp) || wp is < 1024 or > 65535) return new(false, "Port must be 1024-65535 or 'off'.");
                if (string.IsNullOrEmpty(P.WebHash)) return new(false, "Set a password first: kidguard web-password");
                P.WebPort = wp; Store.SavePolicy(); WebServer.Apply(); Store.Log($"Web UI enabled on port {wp}");
                return new(true, $"Web UI: https://<pc-ip>:{wp} (LAN + Tailscale only)\nServer certificate SHA-256:\n{WebServer.Fingerprint()}\niPhone: install the CA profile first (run 'web ca' for the steps), then the page opens without a warning.");

            case "web-password":
                if (a.Count < 1 || !Store.WebPasswordStrongEnough(a[0]))
                    return new(false, "Web password needs 12+ chars with at least 3 of: lower, upper, digit, symbol.");
                Store.SetWebPassword(a[0]); Store.SavePolicy(); Store.Log("Web password changed");
                return new(true, "Web password set.");

            case "change-pin":
                if (a.Count < 1 || a[0].Length < 6) return new(false, "New PIN must be at least 6 characters.");
                Store.SetPin(a[0]); Store.Log("PIN changed");
                return Saved();

            case "notify":
                switch (a.Count > 0 ? a[0].ToLowerInvariant() : "")
                {
                    case "enable":
                        if (Notifier.NtfyEnabled) return new(false, "Already enabled. Run 'notify disable' first to get a new topic.");
                        P.NotifyTopic = Notifier.NewTopic();
                        Store.SavePolicy(); Store.Log("Notifications enabled");
                        return new(true, $"Notifications on. Subscribe in the ntfy app to server {P.NotifyUrl}, topic (shown only once):\n{P.NotifyTopic}");
                    case "disable":
                        P.NotifyTopic = ""; Store.SavePolicy(); Store.Log("Notifications disabled");
                        return new(true, "Notifications off.");
                    case "set-url":
                        if (a.Count < 2 || !Uri.TryCreate(a[1], UriKind.Absolute, out var nu) || nu.Scheme is not ("https" or "http") || !string.IsNullOrEmpty(nu.UserInfo))
                            return new(false, "Usage: notify set-url <https://ntfy.example.com>");
                        P.NotifyUrl = a[1].TrimEnd('/'); Store.SavePolicy(); Store.Log("Notification server changed");
                        return new(true, "Notification server set.");
                    case "set-token":
                        if (a.Count < 2 || a[1].Length > 200 || a[1].Any(c => c < 33 || c > 126)) return new(false, "Usage: notify set-token <token|none>");
                        P.NotifyToken = a[1] == "none" ? "" : a[1]; Store.SavePolicy(); Store.Log("Notification token changed");
                        return new(true, "Notification token set.");
                    case "test":
                        if (!Notifier.Enabled) return new(false, "Notifications are off. Run 'notify enable' or 'push enable'.");
                        Notifier.Test();
                        return new(true, "Test notification queued.");
                    default: return new(false, "Usage: notify enable|disable|set-url <url>|set-token <t>|test");
                }

            case "push":
                switch (a.Count > 0 ? a[0].ToLowerInvariant() : "")
                {
                    case "enable":
                        if (Notifier.PushEnabled) return new(false, "Web push is already on. Run 'push disable' first to create new keys (devices must subscribe again).");
                        (P.VapidPrivate, P.VapidPublic) = WebPush.NewVapidKeys();
                        Store.SavePolicy(); Store.Log("Web push enabled");
                        return new(true, "Web push on. Devices subscribe from the web UI; then run 'push test'.");
                    case "disable":
                        P.VapidPrivate = ""; P.VapidPublic = ""; P.PushSubs.Clear();
                        Store.SavePolicy(); Store.Log("Web push disabled");
                        return new(true, "Web push off, keys and devices removed.");
                    case "list":
                        if (!Notifier.PushEnabled) return new(false, "Web push is off. Run 'push enable'.");
                        if (P.PushSubs.Count == 0) return new(true, "No devices subscribed.");
                        return new(true, string.Join(Environment.NewLine, P.PushSubs.Select((s, i) =>
                            $"{i + 1}. {(s.Label.Length > 0 ? s.Label : "device")}  {new Uri(s.Endpoint).Host}  since {s.CreatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}")));
                    case "test":
                        if (!Notifier.PushEnabled) return new(false, "Web push is off. Run 'push enable'.");
                        if (P.PushSubs.Count == 0) return new(false, "No devices subscribed.");
                        Notifier.Test();
                        return new(true, "Test notification queued.");
                    default: return new(false, "Usage: push enable|disable|list|test");
                }

            case "uninstall": return new(true, Installer.UninstallFromService());

            default: return new(false, "Unknown command. Run kidguard help.");
        }
    }

    static Response Grant(int g)
    {
        Store.U.GrantedMinutes += g; Store.SaveUsage(); Enforcer.ResetWarnings();
        Store.Log($"Parent granted +{g} min today");
        return new(true, $"Granted +{g} minutes for today.");
    }

    static Response Saved()
    {
        Store.SavePolicy();
        Enforcer.ApplyNow();
        Store.Log("Policy changed by parent");
        return new(true, "OK.");
    }

    /// Used/limit per limited app for today; also shown in status (the child may read it).
    public static string AppLimitText()
    {
        var P = Store.P; var now = DateTime.Now;
        if (P.AppLimits.Count == 0) return "No app limits.";
        return string.Join(Environment.NewLine, P.AppLimits.OrderBy(k => k.Key).Select(k =>
        {
            Store.U.AppSeconds.TryGetValue(k.Key, out var used);
            var lim = Store.AppLimitToday(k.Key, now);
            return $"{k.Key}: used {used / 60:F0} min / " + (lim == null ? "no limit today" : $"{lim} min")
                + "  (" + string.Join(" ", k.Value.Select(x => $"{x.Key}={(x.Value < 0 ? "none" : x.Value.ToString())}")) + ")";
        }));
    }

    public const string UsageNotice = "Usage statistics are recorded (time and app names only).";

    /// Everything the history holds for the last N days, as text. No PIN: the child can read exactly what is stored.
    static string UsageText(int days)
    {
        var sb = new StringBuilder();
        sb.AppendLine(UsageNotice + " Stored per day: minutes used, minutes granted, lock count, request count, seconds per app (exe name) with a visible window.");
        var range = Store.HistoryRange(days);
        foreach (var (date, day, u) in range)
            sb.AppendLine(u == null ? $"{date} {day:ddd}  -" : $"{date} {day:ddd}  used {u.Seconds / 60:F0} min, granted +{u.GrantedMinutes} min, locks {u.LockCount}, requests {u.RequestCount}");
        var top = TopApps(range.Select(r => r.Usage), 20);
        sb.AppendLine("Apps (visible window), total:" + (top.Count == 0 ? " none" : ""));
        foreach (var (exe, sec) in top) sb.AppendLine($"  {exe}: {sec / 60:F0} min");
        return sb.ToString().TrimEnd();
    }

    public static List<KeyValuePair<string, double>> TopApps(IEnumerable<DayUsage?> days, int n) =>
        days.Where(d => d != null).SelectMany(d => d!.AppSeconds).GroupBy(x => x.Key)
            .Select(g => new KeyValuePair<string, double>(g.Key, g.Sum(x => x.Value))).OrderByDescending(x => x.Value).Take(n).ToList();

    /// Weekly summary for the push digest: totals and app names only.
    public static string DigestText()
    {
        var range = Store.HistoryRange(7);
        var used = range.Select(r => r.Usage?.Seconds ?? 0).ToList();
        int over = range.Count(r => r.Usage != null && Store.LimitFor(r.Day) is { } l && r.Usage.Seconds / 60 > l + r.Usage.GrantedMinutes);
        var top = TopApps(range.Select(r => r.Usage), 3);
        return $"Last 7 days: avg {used.Average() / 60:F0} min/day, {over} day(s) over limit"
            + (top.Count > 0 ? ", top apps: " + string.Join(", ", top.Select(t => $"{t.Key} {t.Value / 60:F0} min")) : "");
    }

    static string Status()
    {
        var P = Store.P; var now = DateTime.Now;
        var (ok, rem, why) = Store.Evaluate(now);
        var sb = new StringBuilder();
        sb.AppendLine($"Children:       {string.Join(", ", P.Children)}");
        sb.AppendLine($"Today {Store.U.Day}: used {Store.U.UsedSeconds / 60:F0} min, granted +{Store.U.GrantedMinutes} min");
        sb.AppendLine(ok ? (rem == double.MaxValue ? "Right now:     allowed (no limit)" : $"Right now:     allowed, {rem / 60:F0} min left")
                         : $"Right now:     LOCKED ({why})");
        sb.AppendLine("Daily minutes:  " + (P.DailyMinutes.Count == 0 ? "-" : string.Join(" ", P.DailyMinutes.Select(k => $"{k.Key}={(k.Value < 0 ? "none" : k.Value.ToString())}"))));
        sb.AppendLine("Allowed hours:  " + (P.Windows.Count == 0 ? "-" : string.Join(" ", P.Windows.Select(k => $"{k.Key}={k.Value}"))));
        sb.AppendLine("Notifications:  " + (Notifier.Enabled ? (Notifier.NtfyEnabled ? $"ntfy on (server {P.NotifyUrl}, topic hidden{(P.NotifyToken.Length > 0 ? ", token set" : "")})" : "ntfy off")
            + (Notifier.PushEnabled ? $", web push on ({P.PushSubs.Count} device(s))" : "") : "off"));
        sb.AppendLine("Usage stats:    " + UsageNotice + " Run 'usage' to see exactly what is stored.");
        sb.AppendLine("Blocked apps:   " + string.Join(", ", P.BlockedApps));
        sb.AppendLine("App limits:     " + (P.AppLimits.Count == 0 ? "-" : Environment.NewLine + string.Join(Environment.NewLine, AppLimitText().Split(Environment.NewLine).Select(l => "  " + l))));
        sb.AppendLine("Blocked sites:  " + (P.BlockedSites.Count == 0 ? "-" : string.Join(", ", P.BlockedSites)));
        sb.AppendLine("Web filter:     SafeSearch " + (P.SafeSearch && P.HardenBrowsers ? "on" : "off")
            + ", presets " + (P.Presets.Count == 0 ? "-" : string.Join("+", P.Presets))
            + ", allow-only " + (P.AllowOnly ? "on (" + (P.AllowedSites.Count == 0 ? "no sites" : string.Join(", ", P.AllowedSites)) + ")" : "off"));
        var events = File.Exists(Store.LogFile)
            ? File.ReadAllLines(Store.LogFile).Where(l => l.Contains("TAMPER") || l.Contains("WARN")).TakeLast(5).ToList() : new();
        sb.AppendLine("Recent tamper/warn events:" + (events.Count == 0 ? " none" : ""));
        foreach (var e in events) sb.AppendLine("  " + e);
        return sb.ToString().TrimEnd();
    }
}
