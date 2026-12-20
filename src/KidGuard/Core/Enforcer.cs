using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using Microsoft.Win32;

namespace KidGuard;

/// All enforcement logic. Tick() runs every 2 s inside the service (under Store.Gate).
public static class Enforcer
{
    static long lastTs = Stopwatch.GetTimestamp();
    static DateTime lastWall = DateTime.Now;
    static bool warned5, warned1, denyLogged;
    static readonly Dictionary<int, DateTime> pendingDisconnect = new();   // session id -> when to disconnect
    const int NoticeSeconds = 8;
    static string? noticeCur = "<unset>";                                  // last logon notice written (null = none)
    const string PolKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    static int tick;
    static HashSet<SecurityIdentifier> kidSids = new();
    static readonly Dictionary<string, SecurityIdentifier?> sidCache = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<string, string> origNameCache = new();
    static readonly HashSet<string> appWarn5 = new(), appWarn1 = new();   // per-app warnings sent today
    static readonly Dictionary<string, DateTime> noticeAt = new();       // "session:exe" -> last kill notice (rate limit)

    public static void Init() { lock (Store.Gate) RefreshKids(); }

    public static void RefreshKids()
    {
        sidCache.Clear();
        kidSids = Store.P.Children.Select(Native.SidOf).Where(s => s != null).Select(s => s!).ToHashSet();
    }

    public static void ResetWarnings() { warned5 = warned1 = false; appWarn5.Clear(); appWarn1.Clear(); }

    static SecurityIdentifier? Resolve(string acct)
    {
        if (!sidCache.TryGetValue(acct, out var s)) { s = Native.SidOf(acct); sidCache[acct] = s; }
        return s;
    }

    static List<SessionInfo> ChildSessions()
    {
        var res = new List<SessionInfo>();
        foreach (var s in Native.Sessions())
        {
            if (string.IsNullOrEmpty(s.User)) continue;
            var sid = Resolve(string.IsNullOrEmpty(s.Domain) ? s.User : $"{s.Domain}\\{s.User}");
            if (sid != null && kidSids.Contains(sid)) res.Add(s);
        }
        return res;
    }

    public static void Tick()
    {
        lock (Store.Gate)
        {
            var ts = Stopwatch.GetTimestamp();
            double dt = Math.Min((ts - lastTs) / (double)Stopwatch.Frequency, 10); // monotonic; sleep never counts
            lastTs = ts;
            var now = DateTime.Now;
            CheckClock(now, dt);
            RollDay(now);

            var sessions = ChildSessions();
            var active = sessions.Where(s => s.State == Native.WTSActive).ToList();
            if (active.Count > 0) Store.U.UsedSeconds += dt;

            var (ok, rem, why) = Store.Evaluate(now);
            if (!ok)
            {
                // message screen before the logon prompt, so the child sees the reason before signing in
                var parent = Store.P.Locked;
                var note = Store.RequestNote();
                SetLogonNotice((parent
                    ? "KidGuard: a parent locked this computer for the child account.\r\n\r\nThe child session is locked again a few seconds after signing in. Parents: sign in with your own account."
                    : $"KidGuard: computer time for the child account is over ({why}).\r\n\r\nThe child session is locked again a few seconds after signing in. Parents: sign in with your own account.")
                    + (note != null ? "\r\n\r\n" + note : "")
                    + (Notifier.NoticeLine is { } nl ? "\r\n\r\n" + nl : "")
                    + "\r\n\r\n" + Commands.UsageNotice);
                if (active.Count > 0)
                {
                    if (!denyLogged)
                    {
                        Store.Log($"Locked child session: {why}");
                        denyLogged = true;
                        Store.NoteLock();
                        Notifier.Enqueue("limit", active[0].User, parent ? "Locked by a parent" : "Screen time over, session locked");
                    }
                    foreach (var s in active) BeginLock(s, parent
                        ? $"A parent locked this computer.\n\nThis session will be locked in {NoticeSeconds} seconds. Ask a parent."
                        : $"Computer time is over: {why}.\n\nThis session will be locked in {NoticeSeconds} seconds.", !parent);
                }
            }
            else
            {
                SetLogonNotice(null);
                denyLogged = false;
                if (active.Count > 0) Warn(active, rem);
            }
            RunPendingDisconnects(now, active.Select(s => s.Id).ToHashSet());

            var childIds = sessions.Select(s => s.Id).ToHashSet();
            KillBlocked(childIds);
            AppLimits(childIds, active.Select(s => s.Id).ToHashSet(), now, dt);
            AppHistory(active.Select(s => s.Id).ToHashSet(), dt);
            if (ssNew) { ssNew = false; EnforceHosts(false); }   // new SafeSearch IPs arrived from the background resolver
            if (++tick % 15 == 0) Periodic();
        }
    }

    static void CheckClock(DateTime now, double dt)
    {
        var delta = (now - lastWall).TotalSeconds;
        lastWall = now;
        if (delta < -120) Store.Log($"TAMPER?: system clock moved back {-delta:F0}s (day counters keep going forward only)");
        else if (delta > dt + 300) Store.Log($"Clock jumped forward {delta:F0}s (sleep/resume or time change)");
    }

    static void RollDay(DateTime now)
    {
        var today = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (string.IsNullOrEmpty(Store.U.Day)) { Store.U.Day = today; return; }
        if (string.CompareOrdinal(today, Store.U.Day) > 0) // never rolls backwards
        {
            Store.FlushHistory(true);   // closes the old day in the history before the counters reset
            Store.U = new UsageState { Day = today };
            ResetWarnings();
            Store.Log($"New day {today}: usage reset");
            Store.SaveUsage();
        }
    }

    static void Warn(List<SessionInfo> active, double rem)
    {
        if (rem > 300) { ResetWarnings(); return; }
        string? msg = null;
        if (rem <= 60 && !warned1) { warned1 = warned5 = true; msg = "Less than 1 minute of screen time left. Save your work now - the session will be locked."; }
        else if (rem <= 300 && !warned5) { warned5 = true; msg = "About 5 minutes of screen time left. Please save your work."; }
        if (msg == null) return;
        bool last = rem <= 60;
        foreach (var s in active)
            if (last) AskMore(s, msg);
            else Native.Notify(s.Id, "KidGuard", msg);
    }

    // ---------- child "ask for more time" (Yes/No box shown by the service itself, no child-writable channel) ----------
    static readonly HashSet<int> asking = new();   // session ids with an open question

    static string ChildName(SessionInfo s) => s.User;

    /// Shows msg + question as a Yes/No box on a background task so the tick never blocks.
    /// Falls back to a plain notice when the rate limit forbids a request.
    static void AskMore(SessionInfo s, string msg, int timeout = 55)
    {
        var child = ChildName(s);
        var why = Store.RequestBlocked(child);
        if (why != null) { Native.Notify(s.Id, "KidGuard", msg + "\n\n" + why, Math.Min(timeout, 25)); return; }
        if (!asking.Add(s.Id)) return;
        int sid = s.Id;
        Task.Run(() =>
        {
            try
            {
                bool yes = Native.AskYesNo(sid, "KidGuard", msg + $"\n\nAsk a parent for {Store.ReqDefaultMinutes} more minutes?", timeout);
                if (!yes) return;
                string reply;
                lock (Store.Gate) reply = Store.AddRequest(child, Store.ReqDefaultMinutes).Msg;
                Native.Notify(sid, "KidGuard", reply, 10);
            }
            catch (Exception e) { lock (Store.Gate) Store.Log("WARN: request prompt failed: " + e.Message); }
            finally { lock (Store.Gate) asking.Remove(sid); }
        });
    }

    /// Tell a child's active session about a parent decision (no-op if signed out).
    public static void NotifyChild(string child, string msg)
    {
        foreach (var s in ChildSessions().Where(x => x.State == Native.WTSActive && x.User.Equals(child, StringComparison.OrdinalIgnoreCase)))
            Native.Notify(s.Id, "KidGuard", msg, 15);
    }

    /// Show the reason in the child's session, then disconnect it after NoticeSeconds.
    static void BeginLock(SessionInfo s, string message, bool canAsk)
    {
        int sid = s.Id;
        if (pendingDisconnect.ContainsKey(sid)) return;
        if (canAsk) AskMore(s, message, NoticeSeconds);
        else Native.Notify(sid, "KidGuard", message, NoticeSeconds);
        pendingDisconnect[sid] = DateTime.Now.AddSeconds(NoticeSeconds);
    }

    static void RunPendingDisconnects(DateTime now, HashSet<int> activeIds)
    {
        foreach (var (sid, due) in pendingDisconnect.ToList())
        {
            if (!activeIds.Contains(sid)) { pendingDisconnect.Remove(sid); continue; }   // already gone
            if (now < due) continue;
            Native.Disconnect(sid);
            pendingDisconnect.Remove(sid);
        }
    }

    /// Windows legal-notice policy = a message screen shown before every sign-in. Only written on change.
    public static void SetLogonNotice(string? text)
    {
        if (text == noticeCur) return;
        try
        {
            using var k = Registry.LocalMachine.CreateSubKey(PolKey, true);
            if (text != null)
            {
                k.SetValue("LegalNoticeCaption", "KidGuard");
                k.SetValue("LegalNoticeText", text);
            }
            else if ((k.GetValue("LegalNoticeCaption") as string) == "KidGuard")   // never touch a notice we did not write
            {
                k.DeleteValue("LegalNoticeCaption", false);
                k.DeleteValue("LegalNoticeText", false);
            }
            noticeCur = text;
        }
        catch (Exception e) { Store.Log("WARN: logon notice failed: " + e.Message); }
    }

    // ---------- blocked apps ----------
    static void KillBlocked(HashSet<int> sessionIds)
    {
        if (sessionIds.Count == 0 || Store.P.BlockedApps.Count == 0) return;
        var blocked = Store.P.BlockedApps.Select(a => a.ToLowerInvariant()).ToHashSet();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!sessionIds.Contains(p.SessionId)) continue;
                var exe = p.ProcessName.ToLowerInvariant() + ".exe";
                if (blocked.Contains(exe) || blocked.Contains(OriginalName(p)))
                {
                    p.Kill(true);
                    Store.Log($"Killed blocked app {exe} (pid {p.Id})");
                    NoticeKill(p.SessionId, exe, $"{exe} is blocked by a parent and was closed.");
                }
            }
            catch { }
            finally { p.Dispose(); }
        }
    }

    /// One-line WTS notice to the child after a kill; at most one per session+app per 30 s (a relaunch is killed every tick).
    static void NoticeKill(int sessionId, string exe, string msg)
    {
        var key = sessionId + ":" + exe;
        if (noticeAt.TryGetValue(key, out var t) && (DateTime.Now - t).TotalSeconds < 30) return;
        noticeAt[key] = DateTime.Now;
        Native.Notify(sessionId, "KidGuard", msg, 10);
    }

    // ---------- visible-window helper cache (the helper blocks up to seconds: never call it under Store.Gate) ----------
    static readonly ConcurrentDictionary<int, (HashSet<int>? Pids, DateTime At)> visCache = new();
    static readonly ConcurrentDictionary<int, bool> visInFlight = new();
    static readonly TimeSpan VisRefresh = TimeSpan.FromSeconds(2), VisStale = TimeSpan.FromSeconds(10);

    /// Cached helper result for a session; null when missing, stale (>10 s) or the helper failed (callers fail closed).
    /// Kicks a background refresh when the cache is older than 2 s and none is in flight.
    static HashSet<int>? CachedVisible(int sid)
    {
        var now = DateTime.UtcNow;
        bool have = visCache.TryGetValue(sid, out var c);
        if ((!have || now - c.At > VisRefresh) && visInFlight.TryAdd(sid, true))
        {
            Task.Run(() =>
            {
                HashSet<int>? pids = null;
                try { pids = Native.VisibleWindowPidsInSession(sid); } catch { }
                visCache[sid] = (pids, DateTime.UtcNow);
                visInFlight.TryRemove(sid, out _);
            });
        }
        return have && now - c.At <= VisStale ? c.Pids : null;
    }

    // ---------- per-app daily limits ----------
    /// Counts an app only while one of its processes in an ACTIVE child session owns a visible window. Admin sessions are never touched.
    static void AppLimits(HashSet<int> childIds, HashSet<int> activeIds, DateTime now, double dt)
    {
        if (childIds.Count == 0 || Store.P.AppLimits.Count == 0) return;
        var limited = Store.P.AppLimits.Keys.Select(a => a.ToLowerInvariant()).ToHashSet();
        var visible = new Dictionary<int, HashSet<int>?>();   // session id -> visible-window pids (null = helper failed)
        var counted = new HashSet<string>();
        var running = new Dictionary<string, List<(int Sid, Process P)>>();
        foreach (var p in Process.GetProcesses())
        {
            bool keep = false;
            try
            {
                if (!childIds.Contains(p.SessionId)) continue;
                var exe = p.ProcessName.ToLowerInvariant() + ".exe";
                var key = limited.Contains(exe) ? exe : (limited.Contains(OriginalName(p)) ? OriginalName(p) : null);
                if (key == null) continue;
                if (!running.TryGetValue(key, out var l)) running[key] = l = new();
                l.Add((p.SessionId, p)); keep = true;
                if (activeIds.Contains(p.SessionId))
                {
                    // the service cannot see the child's desktop (session 0 isolation): a helper inside that session is asked on a background task; we only read its cached result
                    if (!visible.TryGetValue(p.SessionId, out var vis)) visible[p.SessionId] = vis = CachedVisible(p.SessionId);
                    if (vis == null || vis.Contains(p.Id)) counted.Add(key);   // helper failed: fail closed, count it
                }
            }
            catch { }
            finally { if (!keep) p.Dispose(); }
        }
        foreach (var key in counted)
        {
            Store.U.AppSeconds.TryGetValue(key, out var cur);
            Store.U.AppSeconds[key] = cur + dt;   // monotonic delta; never decreases within a day
        }
        foreach (var (key, procs) in running)
        {
            try
            {
                var lim = Store.AppLimitToday(key, now);
                if (lim == null) continue;
                Store.U.AppSeconds.TryGetValue(key, out var used);
                double rem = lim.Value * 60.0 - used;
                var name = key.EndsWith(".exe") ? key[..^4] : key;
                if (rem <= 0)
                {
                    foreach (var (sid, p) in procs)
                    {
                        try { p.Kill(true); Store.Log($"Killed {key} (pid {p.Id}): daily app limit reached"); } catch { }
                        NoticeKill(sid, key, $"The daily time limit for {name} is used up. It was closed and stays closed until tomorrow.");
                    }
                }
                else if (counted.Contains(key))
                {
                    string? msg = null;
                    if (rem <= 60 && appWarn1.Add(key)) { appWarn5.Add(key); msg = $"{name} has 1 minute left today. Save your work."; }
                    else if (rem <= 300 && appWarn5.Add(key)) msg = $"{name} has 5 minutes left today.";
                    if (msg != null)
                        foreach (var sid in procs.Select(x => x.Sid).Where(activeIds.Contains).Distinct()) Native.Notify(sid, "KidGuard", msg);
                }
            }
            finally { foreach (var (_, p) in procs) p.Dispose(); }
        }
    }

    // ---------- usage history: app names + seconds only ----------
    static double histAcc;

    /// Every ~10 s: adds the elapsed seconds to each exe that owns a visible window in an ACTIVE child session.
    /// Records only the exe name; never window titles, URLs or content. A failed helper records nothing.
    static void AppHistory(HashSet<int> activeIds, double dt)
    {
        if (activeIds.Count == 0) { histAcc = 0; return; }
        histAcc += dt;
        if (histAcc < 10) return;
        double secs = histAcc; histAcc = 0;
        var exes = new HashSet<string>();
        var visible = new Dictionary<int, HashSet<int>?>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!activeIds.Contains(p.SessionId)) continue;
                if (!visible.TryGetValue(p.SessionId, out var vis)) visible[p.SessionId] = vis = CachedVisible(p.SessionId);
                if (vis != null && vis.Contains(p.Id)) exes.Add(p.ProcessName.ToLowerInvariant() + ".exe");
            }
            catch { }
            finally { p.Dispose(); }
        }
        if (exes.Count > 0) Store.AddAppSeconds(exes, secs);
    }

    static void WeeklyDigest(DateTime now)
    {
        if (!Notifier.Enabled || now.DayOfWeek != DayOfWeek.Sunday || now.Hour < 18) return;
        var today = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (Store.H.LastDigest == today) return;
        Store.H.LastDigest = today;
        Store.FlushHistory(true);
        Notifier.Enqueue("digest", Store.P.Children.FirstOrDefault() ?? "-", Commands.DigestText(), "low", "bar_chart", force: true);
    }

    // catches renamed copies (e.g. tor.exe renamed to notepad2.exe)
    static string OriginalName(Process p)
    {
        string key;
        try { key = p.Id + ":" + p.StartTime.Ticks; } catch { return ""; }
        if (origNameCache.TryGetValue(key, out var v)) return v;
        try { v = (p.MainModule?.FileVersionInfo.OriginalFilename ?? "").ToLowerInvariant(); } catch { v = ""; }
        origNameCache[key] = v;
        return v;
    }

    // ---------- every ~30 s ----------
    static void Periodic()
    {
        RefreshKids();
        origNameCache.Clear();
        EnforceHosts(false);
        EnforceBrowserPolicies(Store.P.HardenBrowsers);
        EnforceAdmins();
        Store.CheckIntegrity();
        Store.ExpireRequests();
        Store.SaveUsage();
        Store.FlushHistory(false);
        WeeklyDigest(DateTime.Now);
        Installer.EnsureSafeBoot();
        if (tick % 150 == 0) Installer.SelfHeal(); // every ~5 min: scheduled task + service ACL
    }

    public static void ApplyNow()
    {
        RefreshKids();
        EnforceHosts(false);
        EnforceBrowserPolicies(Store.P.HardenBrowsers);
        EnforceAdmins();
    }

    // ---------- admin group lock-down ----------
    static void EnforceAdmins()
    {
        if (Store.P.AllowedAdminSids.Count == 0) return;
        var allowed = Store.P.AllowedAdminSids.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var members = Native.AdminMembers();
        if (members.Count == 0) return; // read failed: do nothing
        var bad = members.Where(m => kidSids.Contains(m) || !allowed.Contains(m.Value)).ToList();
        if (bad.Count == 0) return;
        if (bad.Count >= members.Count) { Store.Log("WARN: admin check would empty the Administrators group - skipped"); return; }
        foreach (var b in bad)
            if (Native.RemoveAdmin(b)) Store.Log($"TAMPER: removed {b.Value} from Administrators");
    }

    // ---------- hosts-file web blocking ----------
    const string HB = "# >>> KidGuard begin (managed - do not edit)";
    const string HE = "# <<< KidGuard end";

    public static void EnforceHosts(bool remove)
    {
        var path = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
        var lines = (File.Exists(path) ? File.ReadAllText(path) : "").Replace("\r\n", "\n").Split('\n').ToList();
        var baseLines = new List<string>();
        var existing = new List<string>();
        bool inside = false;
        foreach (var l in lines)
        {
            if (l.StartsWith("# >>> KidGuard begin")) { inside = true; continue; }
            if (l.StartsWith("# <<< KidGuard end")) { inside = false; continue; }
            if (inside) existing.Add(l); else baseLines.Add(l);
        }
        var desired = new List<string>();
        var blocked = new List<string>();
        if (!remove)
        {
            foreach (var d in Store.P.BlockedSites.Distinct())
                blocked.AddRange(d.StartsWith("www.") ? new[] { d } : new[] { d, "www." + d });
            // built-in presets are merged in; parent-entered BlockedSites are never touched
            foreach (var pn in Store.P.Presets.Distinct()) blocked.AddRange(Presets.Hosts(pn));
            blocked = blocked.Distinct().ToList();
            foreach (var host in blocked) { desired.Add($"0.0.0.0 {host}"); desired.Add($":: {host}"); }
            if (Store.P.HardenBrowsers && Store.P.SafeSearch) desired.AddRange(SafeSearchLines(blocked));
        }
        if (existing.SequenceEqual(desired)) return;

        while (baseLines.Count > 0 && baseLines[^1].Trim() == "") baseLines.RemoveAt(baseLines.Count - 1);
        if (desired.Count > 0) { baseLines.Add(""); baseLines.Add(HB); baseLines.AddRange(desired); baseLines.Add(HE); }
        try
        {
            if (File.Exists(path)) File.SetAttributes(path, FileAttributes.Normal);
            File.WriteAllText(path, string.Join("\r\n", baseLines) + "\r\n");
        }
        catch (Exception e) { Store.Log("ERROR writing hosts: " + e.Message); return; }
        Installer.Run("ipconfig.exe", "/flushdns");
        Store.Log(remove ? "Hosts block removed" : "Hosts block updated (" + blocked.Count + " hosts)");
    }

    // ---------- SafeSearch via hosts (mapped to the providers' enforcement hosts; IPs refreshed daily) ----------
    static readonly (string[] From, string To)[] SafeMaps =
    {
        (new[] { "www.bing.com" }, "strict.bing.com"),
        (new[] { "www.google.com" }, "forcesafesearch.google.com"),
        (new[] { "duckduckgo.com", "www.duckduckgo.com" }, "safe.duckduckgo.com"),
    };
    static readonly Dictionary<string, List<string>> ssIps = new();   // guarded by ssLock
    static readonly object ssLock = new();
    static DateTime ssResolved = DateTime.MinValue;
    static DateTime ssTry = DateTime.MinValue;
    static bool ssBusy;
    static volatile bool ssNew;   // new IPs arrived: Tick re-asserts the hosts block

    /// Never resolves on the caller's thread: starts a background task (3 s timeout per name) that fills ssIps.
    static void RefreshSafeSearchIps()
    {
        var now = DateTime.UtcNow;
        lock (ssLock)
        {
            if (ssBusy) return;
            bool complete = ssIps.Count == SafeMaps.Length;
            if (complete && now - ssResolved < TimeSpan.FromHours(24)) return;
            if (now - ssTry < TimeSpan.FromMinutes(10)) return;   // failed lookups: retry rarely
            ssTry = now;
            ssBusy = true;
        }
        Task.Run(async () =>
        {
            try
            {
                foreach (var (_, to) in SafeMaps)
                {
                    try
                    {
                        var dns = System.Net.Dns.GetHostAddressesAsync(to);
                        if (await Task.WhenAny(dns, Task.Delay(3000)) != dns) continue;   // timed out: skip this entry
                        var ips = dns.Result.Select(i => i.ToString()).Distinct().ToList();
                        if (ips.Count == 0) continue;
                        lock (ssLock)
                        {
                            if (!ssIps.TryGetValue(to, out var old) || !old.SequenceEqual(ips)) ssNew = true;
                            ssIps[to] = ips;
                        }
                    }
                    catch { }   // resolve failed: keep the previous result, or skip the entry
                }
                lock (ssLock) { if (ssIps.Count == SafeMaps.Length) ssResolved = DateTime.UtcNow; }
            }
            finally { lock (ssLock) ssBusy = false; }
        });
    }

    static IEnumerable<string> SafeSearchLines(List<string> blocked)
    {
        RefreshSafeSearchIps();   // starts a background refresh at most; only the cache is read here
        foreach (var (from, to) in SafeMaps)
        {
            List<string>? ips;
            lock (ssLock) { if (!ssIps.TryGetValue(to, out var cur)) continue; ips = cur.ToList(); }
            foreach (var host in from)
            {
                if (blocked.Contains(host)) continue;
                foreach (var ip in ips) yield return $"{ip} {host}";
            }
        }
    }

    // ---------- browser policies: no DoH (bypasses hosts/DNS filters), no private/guest windows ----------
    static readonly (string Key, string Name, object Val, RegistryValueKind Kind)[] BrowserPolicies =
    {
        (@"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off", RegistryValueKind.String),
        (@"SOFTWARE\Policies\Microsoft\Edge", "InPrivateModeAvailability", 1, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Microsoft\Edge", "BrowserGuestModeEnabled", 0, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off", RegistryValueKind.String),
        (@"SOFTWARE\Policies\Google\Chrome", "IncognitoModeAvailability", 1, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Google\Chrome", "BrowserGuestModeEnabled", 0, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Mozilla\Firefox", "DisablePrivateBrowsing", 1, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", 0, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", 1, RegistryValueKind.DWord),
    };

    // SafeSearch / YouTube restriction (Edge: ForceBingSafeSearch 2 = strict, ForceYouTubeRestrict 2 = strict; Chrome: ForceYouTubeRestrict 2 = strict)
    static readonly (string Key, string Name, object Val, RegistryValueKind Kind)[] SafeSearchPolicies =
    {
        (@"SOFTWARE\Policies\Microsoft\Edge", "ForceBingSafeSearch", 2, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Microsoft\Edge", "ForceGoogleSafeSearch", 1, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Microsoft\Edge", "ForceYouTubeRestrict", 2, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Google\Chrome", "ForceGoogleSafeSearch", 1, RegistryValueKind.DWord),
        (@"SOFTWARE\Policies\Google\Chrome", "ForceYouTubeRestrict", 2, RegistryValueKind.DWord),
    };

    static readonly string[] BrowserRoots = { @"SOFTWARE\Policies\Microsoft\Edge", @"SOFTWARE\Policies\Google\Chrome" };

    /// Allow-list mode: URLBlocklist = ["*"], URLAllowlist = AllowedSites. Remove when values == null.
    static void EnforceUrlList(string key, List<string>? values)
    {
        try
        {
            if (values == null)
            {
                int cut = key.LastIndexOf('\\');
                using var p = Registry.LocalMachine.OpenSubKey(key.Substring(0, cut), true);
                p?.DeleteSubKeyTree(key.Substring(cut + 1), false);
                return;
            }
            using var k = Registry.LocalMachine.CreateSubKey(key);
            var want = values.Select((v, i) => ((i + 1).ToString(), v)).ToDictionary(x => x.Item1, x => x.v);
            var have = k.GetValueNames().ToDictionary(n => n, n => k.GetValue(n) as string);
            if (have.Count == want.Count && want.All(w => have.TryGetValue(w.Key, out var hv) && hv == w.Value)) return;
            if (have.Count > 0) Store.Log("TAMPER: browser policy " + key + " modified - restored");
            foreach (var n in have.Keys) k.DeleteValue(n, false);
            foreach (var w in want) k.SetValue(w.Key, w.Value, RegistryValueKind.String);
        }
        catch { }
    }

    public static void EnforceBrowserPolicies(bool on)
    {
        var P = Store.P;
        // legacy wrong value name written by earlier builds (not a real Edge policy): always delete
        try
        {
            using var lk = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge", true);
            lk?.DeleteValue("ForceYouTubeRestrictedMode", false);
        }
        catch { }
        foreach (var (key, name, val, kind) in SafeSearchPolicies)
        {
            try
            {
                if (on && P.SafeSearch)
                {
                    using var k = Registry.LocalMachine.CreateSubKey(key);
                    var cur = k.GetValue(name);
                    if (!Equals(cur, val)) { if (cur != null) Store.Log($"TAMPER: browser policy {name} modified - restored"); k.SetValue(name, val, kind); }
                }
                else
                {
                    using var k = Registry.LocalMachine.OpenSubKey(key, true);
                    k?.DeleteValue(name, false);
                }
            }
            catch { }
        }
        bool allow = on && P.AllowOnly;
        foreach (var root in BrowserRoots)
        {
            EnforceUrlList(root + @"\URLBlocklist", allow ? new List<string> { "*" } : null);
            EnforceUrlList(root + @"\URLAllowlist", allow ? P.AllowedSites.Distinct().ToList() : null);
        }

        foreach (var (key, name, val, kind) in BrowserPolicies)
        {
            try
            {
                if (on)
                {
                    using var k = Registry.LocalMachine.CreateSubKey(key);
                    if (!Equals(k.GetValue(name), val)) k.SetValue(name, val, kind);
                }
                else
                {
                    using var k = Registry.LocalMachine.OpenSubKey(key, true);
                    k?.DeleteValue(name, false);
                }
            }
            catch { }
        }
    }
}
