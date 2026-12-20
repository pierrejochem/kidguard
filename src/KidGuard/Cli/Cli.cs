using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace KidGuard;

public static class Cli
{
    public static void Usage() => Console.WriteLine(@"KidGuard - parental controls (run from an elevated parent terminal)

  install --child <account> [--pin <pin>] [--harden-boot]   install and start (asks you to choose a PIN unless --pin is given, e.g. from the MSI)
  status                                      today's usage and recent tamper events (no PIN)
  grant <minutes>                             extra time for today
  usage [days]                                time used, grants, locks and app names per day, last 7 (max 60) days (no PIN; shows exactly what is stored)
  usage-clear                                 delete the usage history
  requests                                    list the child's requests for more time (no PIN)
  approve <id> [minutes]                      approve a request (default: the asked minutes)
  deny <id>                                   deny a request
  limit <default|weekday|weekend|mon..sun> <minutes|none|clear>
  window <key> <HH:mm-HH:mm|none|clear>       allowed hours, e.g. window weekday 15:00-20:00 (overnight ok: 22:00-06:00)
  bedtime <key> <HH:mm-HH:mm>                 no-use hours, e.g. bedtime weekday 21:00-07:00 (= allowed 07:00-21:00)
  block-app <x.exe> / unblock-app <x.exe>
  app-limit <x.exe> <key> <minutes|none|off>  daily time limit for one app (only while it has a visible window); key as for limit
  app-limit-list                              used/limit per limited app today (status shows it too)
  grant-app <x.exe> <minutes>                 extra time for one app today
  block-site <example.com> / unblock-site <example.com>
  block-preset <ai|adult> <on|off>            built-in block lists (hosts file, exact names only)
  safe-search <on|off>                        enforce SafeSearch + YouTube restricted mode in Edge/Chrome (and hosts mappings)
  allow-only <on|off>                         Edge/Chrome open only the allowed sites (machine-wide, also for the parent)
  allow-site <example.com> / unallow-site <example.com>
  add-child <account> / remove-child <account>
  allow-admin <account>                       permit another account in Administrators
  lock-now                                    lock the child out until you run unlock
  unlock                                      end a lock-now
  notify enable|disable|set-url <url>|set-token <t|none>|test
                                              parent push notifications via ntfy (tamper, requests, limit reached)
  push enable|disable|list|test               parent notifications as Web Push to subscribed phones (enable creates the VAPID keys)
  log [lines]                                 show the tamper/event log
  web-password                                set the strong password for the phone web UI
  web allow <a.b.c.d/nn|clear>                allow one more client network through the web UI firewall rule (own subnet + Tailscale always allowed)
  web san <ipv4|clear>                        add an extra IPv4 address to the web certificate (e.g. a forwarded address)
  web <port|off|info>                         enable/disable the phone web UI (HTTPS, LAN + Tailscale); info shows URL, cert + CA fingerprints
  web ca [rotate]                             own certificate authority for the phone (iOS profile at /ca.mobileconfig); rotate = new CA, phone must re-trust
  change-pin
  uninstall");

    public static string ReadPin(string prompt)
    {
        Console.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(true);
            if (k.Key == ConsoleKey.Enter) break;
            if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; }
            else if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
        }
        Console.WriteLine();
        return sb.ToString();
    }

    public static int Run(string[] a)
    {
        var cmd = a[0].ToLowerInvariant();
        if (cmd is "help" or "-h" or "--help") { Usage(); return 0; }
        if (cmd == "install") return Installer.InstallCli(a);

        var args = a.Skip(1).ToList();
        var pin = cmd is "status" or "requests" or "usage" ? "" : ReadPin("Parent PIN: ");
        if (cmd == "change-pin")
        {
            var n1 = ReadPin("New PIN (min 6 chars): ");
            if (n1 != ReadPin("Repeat new PIN: ")) { Console.WriteLine("PINs do not match."); return 1; }
            args = new List<string> { n1 };
        }
        if (cmd == "web-password")
        {
            var w1 = ReadPin("New web password (12+ chars, 3 of: lower/upper/digit/symbol): ");
            if (w1 != ReadPin("Repeat web password: ")) { Console.WriteLine("Passwords do not match."); return 1; }
            args = new List<string> { w1 };
        }
        var resp = Send(new Request(cmd, pin, args));
        Console.WriteLine(resp.Msg);
        return resp.Ok ? 0 : 1;
    }

    static Response Send(Request r)
    {
        try
        {
            using var c = new NamedPipeClientStream(".", PipeServer.Name, PipeDirection.InOut);
            c.Connect(3000);
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(r) + "\n");
            c.Write(bytes, 0, bytes.Length);
            c.Flush();
            using var rd = new StreamReader(c, Encoding.UTF8);
            return JsonSerializer.Deserialize<Response>(rd.ReadLine() ?? "") ?? new Response(false, "Empty response");
        }
        catch (Exception e) { return new Response(false, "Cannot reach the KidGuard service: " + e.Message); }
    }
}
