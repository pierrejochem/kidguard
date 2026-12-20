using System.Text.RegularExpressions;

namespace KidGuard;

public sealed class Policy
{
    public List<string> Children { get; set; } = new();                 // child account names
    public Dictionary<string, int> DailyMinutes { get; set; } = new();  // key: default|weekday|weekend|mon..sun ; -1 = unlimited
    public Dictionary<string, string> Windows { get; set; } = new();    // key as above ; "HH:mm-HH:mm" or "none"
    public List<string> BlockedApps { get; set; } = new();              // e.g. "tor.exe"
    public Dictionary<string, Dictionary<string, int>> AppLimits { get; set; } = new();  // exe -> (key as DailyMinutes -> minutes/day, -1 = unlimited)
    public List<string> BlockedSites { get; set; } = new();            // e.g. "example.com"
    public List<string> AllowedAdminSids { get; set; } = new();         // only these may be in Administrators
    public bool HardenBrowsers { get; set; } = true;
    public bool SafeSearch { get; set; } = true;                        // enforced SafeSearch/YouTube restriction (only while HardenBrowsers is on)
    public List<string> Presets { get; set; } = new();                  // enabled built-in block lists: "ai", "adult"
    public bool AllowOnly { get; set; }                                 // Edge/Chrome: block everything except AllowedSites
    public List<string> AllowedSites { get; set; } = new();             // e.g. "school.example.org"
    public bool Locked { get; set; }                                    // parent lock: stays until "unlock"
    public int WebPort { get; set; }                                    // 0 = web UI off
    public List<string> WebExtraRanges { get; set; } = new();           // extra allowed client ranges for the web UI firewall rule (CIDR, IPv4)
    public List<string> WebExtraIps { get; set; } = new();              // extra IPv4 addresses in the web cert SAN (e.g. a NAT/forward address)
    public string WebSalt { get; set; } = "";
    public string WebHash { get; set; } = "";                           // separate strong web password (PBKDF2)
    public string NotifyUrl { get; set; } = "https://ntfy.sh";           // ntfy server
    public string NotifyTopic { get; set; } = "";                       // empty = notifications off; secret, never shown
    public string NotifyToken { get; set; } = "";                       // optional bearer token (self-hosted ntfy); secret
    public string VapidPrivate { get; set; } = "";                      // Web Push (VAPID) signing key, base64url; secret, never shown. Empty = web push off
    public string VapidPublic { get; set; } = "";                       // matching public key (handed to subscribing browsers)
    public List<PushSub> PushSubs { get; set; } = new();                // subscribed devices; endpoints are secret
    public string PinSalt { get; set; } = "";
    public string PinHash { get; set; } = "";
}

/// Small built-in block lists. Hosts has no wildcards, so www/m variants are listed explicitly. Not exhaustive.
public static class Presets
{
    public static readonly string[] Names = { "ai", "adult" };

    static readonly string[] Ai =
    {
        "chatgpt.com", "chat.openai.com", "openai.com", "claude.ai", "gemini.google.com", "bard.google.com",
        "copilot.microsoft.com", "perplexity.ai", "character.ai", "poe.com", "grok.com", "chat.deepseek.com",
        "deepseek.com", "you.com", "meta.ai", "chat.mistral.ai", "pi.ai", "janitorai.com", "chai-research.com"
    };

    static readonly string[] Adult =
    {
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com", "spankbang.com",
        "tube8.com", "eporner.com", "beeg.com", "porn.com", "chaturbate.com", "stripchat.com", "livejasmin.com",
        "onlyfans.com", "brazzers.com", "rule34.xxx", "nhentai.net", "e-hentai.org", "hentaihaven.xxx"
    };

    /// Exact host names for a preset (domain, www. and m. variants).
    public static List<string> Hosts(string name)
    {
        var src = name == "ai" ? Ai : name == "adult" ? Adult : Array.Empty<string>();
        var l = new List<string>();
        foreach (var d in src) { l.Add(d); if (!d.StartsWith("www.")) l.Add("www." + d); l.Add("m." + d); }
        return l;
    }
}

public sealed class UsageState
{
    public string Day { get; set; } = "";
    public double UsedSeconds { get; set; }
    public int GrantedMinutes { get; set; }
    public Dictionary<string, double> AppSeconds { get; set; } = new();  // exe -> seconds with a visible window today (never decreases within a day)
    public Dictionary<string, int> AppGranted { get; set; } = new();     // exe -> extra minutes granted today
}

/// One day of the usage history. Exactly these fields are collected, nothing else: no window titles, URLs,
/// search terms, screenshots or keystrokes. AppSeconds = exe name -> seconds with a visible window (top 20 kept).
public sealed class DayUsage
{
    public double Seconds { get; set; }
    public int GrantedMinutes { get; set; }
    public int LockCount { get; set; }
    public int RequestCount { get; set; }
    public Dictionary<string, double> AppSeconds { get; set; } = new();
}

/// Rolling 60-day history, key = yyyy-MM-dd.
public sealed class UsageHistory
{
    public Dictionary<string, DayUsage> Days { get; set; } = new();
    public string LastDigest { get; set; } = "";   // date of the last weekly digest push
}

/// Child's "ask for more time" request. Created only by the SYSTEM service after the child answered Yes in a
/// WTS message box; fixed reason text, no free input. A request never changes policy by itself.
public sealed class TimeRequest
{
    public int Id { get; set; }
    public string Child { get; set; } = "";
    public int Minutes { get; set; }
    public string Reason { get; set; } = "Child asked for more computer time";
    public DateTime CreatedUtc { get; set; }
    public string Status { get; set; } = "pending";   // pending | approved | denied | expired
    public DateTime? DecidedUtc { get; set; }
}

public sealed class RequestBook
{
    public int NextId { get; set; } = 1;
    public List<TimeRequest> Items { get; set; } = new();
}

public sealed record Request(string Cmd, string Pin, List<string> Args);
public sealed record Response(bool Ok, string Msg);

public static class Rules
{
    public static readonly string[] Keys = { "default", "weekday", "weekend", "mon", "tue", "wed", "thu", "fri", "sat", "sun" };

    public static string DayKey(DateTime d) => d.DayOfWeek switch
    {
        DayOfWeek.Monday => "mon", DayOfWeek.Tuesday => "tue", DayOfWeek.Wednesday => "wed",
        DayOfWeek.Thursday => "thu", DayOfWeek.Friday => "fri", DayOfWeek.Saturday => "sat", _ => "sun"
    };

    // most specific key wins: mon > weekday/weekend > default
    public static bool TryResolve<T>(Dictionary<string, T> map, DateTime d, out T value)
    {
        if (map.TryGetValue(DayKey(d), out value!)) return true;
        var grp = d.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday ? "weekend" : "weekday";
        if (map.TryGetValue(grp, out value!)) return true;
        return map.TryGetValue("default", out value!);
    }

    public static bool TryParseWindow(string w, out TimeSpan start, out TimeSpan end)
    {
        start = end = default;
        var m = Regex.Match(w, @"^(\d{1,2}:\d{2})-(\d{1,2}:\d{2})$");
        return m.Success && TimeSpan.TryParse(m.Groups[1].Value, out start)
            && TimeSpan.TryParse(m.Groups[2].Value, out end) && start != end
            && start < TimeSpan.FromDays(1) && end < TimeSpan.FromDays(1);
    }

    /// Window belongs to the day it STARTS on. start>end wraps past midnight (e.g. 22:00-06:00).
    /// Returns true if t is inside the window; for wrap windows, "tail" is the part after midnight (t<end) that
    /// belongs to the previous day's key. minutesToEnd is time until the window end, across midnight if needed.
    public static bool InWindow(TimeSpan s, TimeSpan e, TimeSpan t, bool previousDay, out double secondsToEnd)
    {
        secondsToEnd = 0;
        if (s < e)
        {
            if (previousDay || t < s || t >= e) return false;
            secondsToEnd = (e - t).TotalSeconds;
            return true;
        }
        if (previousDay)
        {
            if (t >= e) return false;
            secondsToEnd = (e - t).TotalSeconds;
            return true;
        }
        if (t < s) return false;
        secondsToEnd = (e - t).TotalSeconds + 86400;
        return true;
    }

    public static readonly Regex ExeRx = new(@"^[A-Za-z0-9._-]{1,80}\.exe$", RegexOptions.Compiled);
    public static readonly Regex DomainRx = new(@"^([a-z0-9-]+\.)+[a-z]{2,}$", RegexOptions.Compiled);
}
