using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

namespace KidGuard;

/// Persistent state: policy + usage live in an ACL-locked folder AND a mirrored registry key.
/// If either is altered or deleted, the service restores it from memory and logs a TAMPER line.
public static class Store
{
    public static readonly object Gate = new();
    public static readonly string Data = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KidGuard");
    public static string PolicyFile => Path.Combine(Data, "policy.json");
    static string RequestFile => Path.Combine(Data, "requests.json");
    static string UsageFile => Path.Combine(Data, "usage.json");
    static string HistoryFile => Path.Combine(Data, "history.json");
    public static string LogFile => Path.Combine(Data, "tamper.log");
    public const string RegPath = @"SOFTWARE\KidGuard";
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static Policy P = new();
    public static UsageState U = new();
    public static UsageHistory H = new();
    static string? histWritten;                    // last JSON written to file + registry (integrity baseline)
    static DateTime histFlushed = DateTime.MinValue;
    public const int HistoryDays = 60, HistoryApps = 20;
    static readonly TimeSpan HistoryFlushGap = TimeSpan.FromMinutes(5);
    static RequestBook Book = new();
    public static List<TimeRequest> Requests => Book.Items;

    static string Ser<T>(T v) => JsonSerializer.Serialize(v, Json);

    // ---------- load / save ----------
    public static void Load()
    {
        lock (Gate)
        {
            Directory.CreateDirectory(Data);
            Policy? p = null;
            try { if (File.Exists(PolicyFile)) p = JsonSerializer.Deserialize<Policy>(File.ReadAllText(PolicyFile)); }
            catch { Log("ERROR: policy file unreadable"); }
            if (p == null)
            {
                try
                {
                    var r = ReadReg("Policy");
                    if (r != null) { p = JsonSerializer.Deserialize<Policy>(r); Log("Policy restored from registry mirror"); }
                }
                catch { }
            }
            if (p == null) { Log("ERROR: no valid policy found - nothing is enforced until you reinstall"); p = new Policy(); }
            P = p;
            LoadUsage();
            LoadHistory();
            try { if (File.Exists(RequestFile)) Book = JsonSerializer.Deserialize<RequestBook>(File.ReadAllText(RequestFile)) ?? new(); }
            catch { Log("ERROR: requests file unreadable"); Book = new(); }
        }
    }

    public static void SavePolicy() { lock (Gate) WritePolicy(Ser(P)); }

    static void WritePolicy(string json)
    {
        Directory.CreateDirectory(Data);
        File.WriteAllText(PolicyFile, json);
        WriteReg("Policy", json);
    }

    static void LoadUsage()
    {
        UsageState? f = null, r = null;
        try { if (File.Exists(UsageFile)) f = JsonSerializer.Deserialize<UsageState>(File.ReadAllText(UsageFile)); } catch { }
        try { var s = ReadReg("Usage"); if (s != null) r = JsonSerializer.Deserialize<UsageState>(s); } catch { }
        if (f == null) U = r ?? new UsageState();
        else if (r == null) U = f;
        else
        {
            int c = string.CompareOrdinal(f.Day, r.Day);
            U = c != 0 ? (c > 0 ? f : r) : (f.UsedSeconds >= r.UsedSeconds ? f : r); // deleting one copy never lowers usage
            if (c == 0)   // per-app counters: higher value wins per exe
            {
                var o = ReferenceEquals(U, f) ? r : f;
                foreach (var (k, v) in o.AppSeconds) if (!U.AppSeconds.TryGetValue(k, out var cur) || v > cur) U.AppSeconds[k] = v;
                foreach (var (k, v) in o.AppGranted) if (!U.AppGranted.TryGetValue(k, out var cur) || v > cur) U.AppGranted[k] = v;
            }
        }
    }

    public static void SaveUsage()
    {
        lock (Gate)
        {
            try { var j = Ser(U); File.WriteAllText(UsageFile, j); WriteReg("Usage", j); } catch { }
        }
    }

    // ---------- usage history (all under Gate) ----------
    static string SerCompact<T>(T v) => JsonSerializer.Serialize(v);

    static void LoadHistory()
    {
        UsageHistory? f = null, r = null;
        try { if (File.Exists(HistoryFile)) f = JsonSerializer.Deserialize<UsageHistory>(File.ReadAllText(HistoryFile)); } catch { }
        try { var s = ReadReg("History"); if (s != null) r = JsonSerializer.Deserialize<UsageHistory>(s); } catch { }
        H = f ?? r ?? new UsageHistory();
        if (f != null && r != null)   // deleting or editing one copy never lowers the numbers: higher value wins per field
        {
            foreach (var (k, o) in r.Days)
            {
                if (!H.Days.TryGetValue(k, out var c)) { H.Days[k] = o; continue; }
                c.Seconds = Math.Max(c.Seconds, o.Seconds); c.GrantedMinutes = Math.Max(c.GrantedMinutes, o.GrantedMinutes);
                c.LockCount = Math.Max(c.LockCount, o.LockCount); c.RequestCount = Math.Max(c.RequestCount, o.RequestCount);
                foreach (var (a, v) in o.AppSeconds) if (!c.AppSeconds.TryGetValue(a, out var cur) || v > cur) c.AppSeconds[a] = v;
            }
            if (string.CompareOrdinal(r.LastDigest, H.LastDigest) > 0) H.LastDigest = r.LastDigest;
        }
        TrimHistory();
        WriteHistory();
    }

    /// Today's entry (created on demand). Null before the first day rollover set the day.
    public static DayUsage? TodayUsage()
    {
        if (string.IsNullOrEmpty(U.Day)) return null;
        if (!H.Days.TryGetValue(U.Day, out var d)) H.Days[U.Day] = d = new DayUsage();
        return d;
    }

    public static void NoteLock() { lock (Gate) { var d = TodayUsage(); if (d != null) d.LockCount++; } }
    public static void NoteRequest() { lock (Gate) { var d = TodayUsage(); if (d != null) d.RequestCount++; } }

    /// Adds seconds for exes that own a visible window (called by the enforcer, never any title or content).
    public static void AddAppSeconds(IEnumerable<string> exes, double dt)
    {
        lock (Gate)
        {
            var d = TodayUsage(); if (d == null) return;
            foreach (var e in exes) { d.AppSeconds.TryGetValue(e, out var cur); d.AppSeconds[e] = cur + dt; }
        }
    }

    static void TrimHistory()
    {
        foreach (var k in H.Days.Keys.Where(k => !DateTime.TryParseExact(k, "yyyy-MM-dd", null, System.Globalization.DateTimeStyles.None, out _)).ToList()) H.Days.Remove(k);
        foreach (var k in H.Days.Keys.OrderByDescending(k => k, StringComparer.Ordinal).Skip(HistoryDays).ToList()) H.Days.Remove(k);
        foreach (var d in H.Days.Values)
            if (d.AppSeconds.Count > HistoryApps)
                d.AppSeconds = d.AppSeconds.OrderByDescending(x => x.Value).Take(HistoryApps).ToDictionary(x => x.Key, x => x.Value);
    }

    static void WriteHistory()
    {
        var j = SerCompact(H);
        try { Directory.CreateDirectory(Data); File.WriteAllText(HistoryFile, j); WriteReg("History", j); histWritten = j; histFlushed = DateTime.UtcNow; } catch { }
    }

    /// Copies today's counters from UsageState, trims, and writes at most every 5 min unless forced (rollover, stop, clear).
    public static void FlushHistory(bool force)
    {
        lock (Gate)
        {
            var d = TodayUsage();
            if (d != null)
            {
                d.Seconds = Math.Max(d.Seconds, U.UsedSeconds);
                d.GrantedMinutes = Math.Max(d.GrantedMinutes, U.GrantedMinutes);
            }
            TrimHistory();
            if (!force && DateTime.UtcNow - histFlushed < HistoryFlushGap) return;
            WriteHistory();
        }
    }

    public static void ClearHistory()
    {
        lock (Gate) { H = new UsageHistory { LastDigest = H.LastDigest }; WriteHistory(); }
    }

    /// Oldest to newest, one entry per calendar day (null = nothing recorded). Current day included.
    public static List<(string Date, DateTime Day, DayUsage? Usage)> HistoryRange(int days)
    {
        lock (Gate)
        {
            var res = new List<(string, DateTime, DayUsage?)>();
            for (int i = days - 1; i >= 0; i--)
            {
                var dt = DateTime.Now.Date.AddDays(-i);
                var k = dt.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                res.Add((k, dt, H.Days.TryGetValue(k, out var u) ? u : null));
            }
            return res;
        }
    }

    /// Daily limit in minutes that the current policy gives that date (null = none).
    public static int? LimitFor(DateTime day) => Rules.TryResolve(P.DailyMinutes, day, out int l) && l >= 0 ? l : null;

    // ---------- child time requests (all under Gate) ----------
    public const int ReqDefaultMinutes = 15, ReqMaxMinutes = 60, ReqMinGapMinutes = 10, ReqMaxPerDay = 3, ReqExpireHours = 12;

    static void SaveRequests() { try { File.WriteAllText(RequestFile, Ser(Book)); } catch { } }

    /// Marks old pending requests expired and drops decided ones older than 7 days.
    public static void ExpireRequests()
    {
        lock (Gate)
        {
            bool ch = false;
            foreach (var r in Book.Items.Where(r => r.Status == "pending" && DateTime.UtcNow - r.CreatedUtc > TimeSpan.FromHours(ReqExpireHours)))
            { r.Status = "expired"; r.DecidedUtc = DateTime.UtcNow; ch = true; Log($"REQUEST: #{r.Id} from {r.Child} expired"); }
            ch |= Book.Items.RemoveAll(r => r.Status != "pending" && DateTime.UtcNow - r.CreatedUtc > TimeSpan.FromDays(7)) > 0;
            if (ch) SaveRequests();
        }
    }

    /// Rate limit: 1 pending per child, 10 min between requests, 3 per day. Returns null if a request is allowed.
    public static string? RequestBlocked(string child)
    {
        lock (Gate)
        {
            ExpireRequests();
            var mine = Book.Items.Where(r => r.Child.Equals(child, StringComparison.OrdinalIgnoreCase)).ToList();
            if (mine.Any(r => r.Status == "pending")) return "A request is already waiting for a parent.";
            if (mine.Any(r => DateTime.UtcNow - r.CreatedUtc < TimeSpan.FromMinutes(ReqMinGapMinutes))) return "Please wait a few minutes before asking again.";
            if (mine.Count(r => r.CreatedUtc.ToLocalTime().Date == DateTime.Now.Date) >= ReqMaxPerDay) return "No more requests are possible today.";
            return null;
        }
    }

    public static (bool Ok, string Msg) AddRequest(string child, int minutes)
    {
        lock (Gate)
        {
            var why = RequestBlocked(child);
            if (why != null) return (false, why);
            var r = new TimeRequest { Id = Book.NextId++, Child = child, Minutes = Math.Clamp(minutes, 1, ReqMaxMinutes), CreatedUtc = DateTime.UtcNow };
            Book.Items.Add(r);
            NoteRequest();
            SaveRequests();
            Log($"REQUEST: #{r.Id} {child} asks for +{r.Minutes} min");
            Notifier.Enqueue("request", child, $"Asks for +{r.Minutes} min", "high", "hourglass_flowing_sand");
            return (true, "Your request was sent to a parent.");
        }
    }

    /// Decide a pending request (caller holds authentication). Returns the request or null + error.
    public static (TimeRequest? R, string Err) Decide(int id, bool approve)
    {
        lock (Gate)
        {
            ExpireRequests();
            var r = Book.Items.FirstOrDefault(x => x.Id == id);
            if (r == null) return (null, "No such request.");
            if (r.Status != "pending") return (null, $"Request #{id} is already {r.Status}.");
            r.Status = approve ? "approved" : "denied"; r.DecidedUtc = DateTime.UtcNow;
            SaveRequests();
            return (r, "");
        }
    }

    /// Extra line for the logon notice: pending request or a recent denial.
    public static string? RequestNote()
    {
        lock (Gate)
        {
            if (Book.Items.Any(r => r.Status == "pending")) return "A request for more time is waiting for a parent.";
            var last = Book.Items.Where(r => r.Status is "denied" or "approved").OrderByDescending(r => r.DecidedUtc).FirstOrDefault();
            if (last?.Status == "denied" && DateTime.UtcNow - last.DecidedUtc < TimeSpan.FromHours(2)) return "Your last request for more time was denied.";
            return null;
        }
    }

    /// Detects policy.json / registry mirror being edited or deleted behind our back.
    public static void CheckIntegrity()
    {
        lock (Gate)
        {
            var json = Ser(P);
            string? disk = null;
            try { disk = File.Exists(PolicyFile) ? File.ReadAllText(PolicyFile) : null; } catch { }
            if (disk != json) { Log("TAMPER: policy file missing or modified - restored"); try { File.WriteAllText(PolicyFile, json); } catch { } }
            var reg = ReadReg("Policy");
            if (reg != json) { if (reg != null) Log("TAMPER: registry policy mirror modified - restored"); WriteReg("Policy", json); }
            if (histWritten != null)   // history baseline = what we last wrote (memory is flushed only every 5 min)
            {
                string? hd = null;
                try { hd = File.Exists(HistoryFile) ? File.ReadAllText(HistoryFile) : null; } catch { }
                if (hd != histWritten) { Log("TAMPER: usage history file missing or modified - restored"); try { File.WriteAllText(HistoryFile, histWritten); } catch { } }
                var hr = ReadReg("History");
                if (hr != histWritten) { if (hr != null) Log("TAMPER: registry usage history mirror modified - restored"); WriteReg("History", histWritten); }
            }
        }
    }

    // ---------- registry mirror ----------
    internal static string? ReadReg(string name)
    {
        try { using var k = Registry.LocalMachine.OpenSubKey(RegPath); return k?.GetValue(name) as string; } catch { return null; }
    }
    internal static void WriteReg(string name, string value)
    {
        try { using var k = Registry.LocalMachine.CreateSubKey(RegPath); k.SetValue(name, value); } catch { }
    }

    // ---------- PIN ----------
    public static void SetPin(string pin)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        P.PinSalt = Convert.ToBase64String(salt);
        P.PinHash = HashPin(pin, salt);
    }
    public static bool VerifyPin(string pin)
    {
        if (string.IsNullOrEmpty(P.PinHash)) return false;
        var expected = Convert.FromBase64String(P.PinHash);
        var actual = Convert.FromBase64String(HashPin(pin, Convert.FromBase64String(P.PinSalt)));
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
    public static bool WebPasswordStrongEnough(string p) =>
        p.Length >= 12 && new[] { p.Any(char.IsLower), p.Any(char.IsUpper), p.Any(char.IsDigit), p.Any(c => !char.IsLetterOrDigit(c)) }.Count(x => x) >= 3;
    public static void SetWebPassword(string pw)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        P.WebSalt = Convert.ToBase64String(salt);
        P.WebHash = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(pw, salt, 600_000, HashAlgorithmName.SHA256, 32));
    }
    public static bool VerifyWebPassword(string pw)
    {
        if (string.IsNullOrEmpty(P.WebHash) || pw.Length > 256) return false;
        var expected = Convert.FromBase64String(P.WebHash);
        var actual = Rfc2898DeriveBytes.Pbkdf2(pw, Convert.FromBase64String(P.WebSalt), 600_000, HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
    static string HashPin(string pin, byte[] salt) =>
        Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(pin, salt, 200_000, HashAlgorithmName.SHA256, 32));

    // ---------- policy evaluation ----------
    /// Is the child allowed to use the PC right now? Returns remaining seconds (double.MaxValue if unlimited).
    public static (bool Allowed, double Remaining, string Why) Evaluate(DateTime now)
    {
        if (P.Locked) return (false, 0, "locked by a parent");
        double rem = double.MaxValue;
        if (Rules.TryResolve(P.DailyMinutes, now, out int lim) && lim >= 0)
        {
            rem = (lim + U.GrantedMinutes) * 60.0 - U.UsedSeconds;
            if (rem <= 0) return (false, 0, "daily screen-time limit reached");
        }
        if (Rules.TryResolve(P.Windows, now, out string? w) && w != null && w != "none"
            && Rules.TryParseWindow(w, out var s, out var e))
        {
            var t = now.TimeOfDay;
            double wr;
            bool ok = Rules.InWindow(s, e, t, false, out wr);
            // wrap window of the previous day may still be running (t < its end); union with today's window
            if (!ok && Rules.TryResolve(P.Windows, now.AddDays(-1), out string? pw) && pw != null && pw != "none"
                && Rules.TryParseWindow(pw, out var ps, out var pe) && ps > pe)
                ok = Rules.InWindow(ps, pe, t, true, out wr);
            if (!ok) return (false, 0, $"outside allowed hours ({w})");
            rem = Math.Min(rem, wr);
        }
        return (true, rem, "");
    }

    /// Minutes allowed today for an app (limit + grant), or null when the app has no limit today.
    public static int? AppLimitToday(string exe, DateTime now)
    {
        if (!P.AppLimits.TryGetValue(exe, out var map) || !Rules.TryResolve(map, now, out int lim) || lim < 0) return null;
        return lim + (U.AppGranted.TryGetValue(exe, out var g) ? g : 0);
    }

    // ---------- log ----------
    public static void Log(string msg)
    {
        try
        {
            Directory.CreateDirectory(Data);
            var fi = new FileInfo(LogFile);
            if (fi.Exists && fi.Length > 1_000_000) File.Move(LogFile, LogFile + ".1", true);
            File.AppendAllText(LogFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {msg}{Environment.NewLine}");
        }
        catch { }
        // push only the event type; the log text itself (may name files/sites) is never sent
        if (msg.StartsWith("TAMPER", StringComparison.Ordinal))
            Notifier.Enqueue("tamper", P.Children.FirstOrDefault() ?? "-", "Tamper event detected", "high", "warning");
    }
}
