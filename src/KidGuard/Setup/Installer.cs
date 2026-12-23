using System.Diagnostics;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace KidGuard;

public static class Installer
{
    public const string ServiceName = "KidGuard";
    const string TaskName = "KidGuard Watchdog";
    public static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KidGuard");
    public static string InstallExe => Path.Combine(InstallDir, "kidguard.exe");
    static string BackupExe => Path.Combine(Store.Data, "backup", "kidguard.exe");

    // Admins may query and start, but NOT stop/pause/reconfigure/delete/change the ACL. SYSTEM has full control.
    const string HardSddl = "D:(D;;DCWPDTSDWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
    const string DefaultSddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    public static (int Code, string Output) Run(string file, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync(); var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(60_000)) { try { p.Kill(true); } catch { } return (-1, "timeout"); }
            return (p.ExitCode, o.Result + e.Result);
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }

    static bool IsElevated() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    // ================= install =================
    public static int InstallCli(string[] a)
    {
        string? child = null, pinArg = null; bool harden = false;
        for (int i = 1; i < a.Length; i++)
        {
            if (a[i] == "--child" && i + 1 < a.Length) child = a[++i];
            else if (a[i] == "--pin" && i + 1 < a.Length) pinArg = a[++i];
            else if (a[i] == "--harden-boot") harden = true;
        }
        if (child == null) { Console.WriteLine("Usage: kidguard install --child <account> [--pin <pin>] [--harden-boot]"); return 1; }
        if (pinArg != null && pinArg.Length < 6) { Console.WriteLine("PIN must be at least 6 characters."); return 1; }
        if (!IsElevated()) { Console.WriteLine("Run this from an elevated (administrator) terminal."); return 1; }
        if (Run("sc.exe", "query", ServiceName).Code != 1060) { Console.WriteLine("Already installed. Use 'kidguard uninstall' first."); return 1; }

        var childSid = Native.SidOf(child);
        if (childSid == null) { Console.WriteLine($"Account '{child}' not found."); return 1; }
        if (WindowsIdentity.GetCurrent().User == childSid) { Console.WriteLine("Run the installer from the PARENT account, not the child's."); return 1; }

        var admins = Native.AdminMembers();
        var parentAdmins = admins.Where(s => s != childSid).ToList();
        if (parentAdmins.Count == 0) { Console.WriteLine("No other administrator exists. Create a separate parent admin account first."); return 1; }

        // --pin is for scripted installs (the MSI): no prompts. It is visible in the process list of this elevated process.
        var pin = pinArg ?? Cli.ReadPin("Choose a parent PIN (min 6 chars): ");
        if (pinArg == null && (pin.Length < 6 || pin != Cli.ReadPin("Repeat PIN: "))) { Console.WriteLine("PIN too short or not matching."); return 1; }

        // 1. folders + ACLs
        Directory.CreateDirectory(Store.Data);
        LockDown(Store.Data);
        Directory.CreateDirectory(InstallDir);
        File.Copy(Environment.ProcessPath!, InstallExe, true);
        Directory.CreateDirectory(Path.GetDirectoryName(BackupExe)!);
        File.Copy(Environment.ProcessPath!, BackupExe, true);
        LockRegistry();

        // 2. policy
        lock (Store.Gate)
        {
            Store.P = new Policy
            {
                Children = { child },
                DailyMinutes = { ["weekday"] = 120, ["weekend"] = 180 },
                Windows = { ["default"] = "07:00-20:30" },
                BlockedApps = Commands.Defaults(),
                AllowedAdminSids = parentAdmins.Select(s => s.Value).ToList(),
                HardenBrowsers = true
            };
            Store.SetPin(pin);
            Store.SavePolicy();
        }
        if (admins.Contains(childSid) && Native.RemoveAdmin(childSid)) Console.WriteLine($"Removed '{child}' from Administrators.");

        // 3. service + watchdog, start, then harden (hardening forbids admins to reconfigure)
        RegisterService();
        EnsureTask();
        Run("sc.exe", "start", ServiceName);
        HardenService();
        EnsureSafeBoot();
        if (harden)
        {
            Run("reagentc.exe", "/disable");
            Run("bcdedit.exe", "/set", "{default}", "recoveryenabled", "No");
            Run("bcdedit.exe", "/set", "{default}", "bootstatuspolicy", "IgnoreAllFailures");
            Console.WriteLine("Boot hardening applied (Windows Recovery disabled).");
        }
        Console.WriteLine($"Installed. '{child}' is now supervised. Try: kidguard status");
        return 0;
    }

    static void LockDown(string dir)
    {
        var ds = new DirectorySecurity();
        ds.SetAccessRuleProtection(true, false);
        foreach (var w in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(w, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(ds);
    }

    static void LockRegistry()
    {
        using var k = Registry.LocalMachine.CreateSubKey(Store.RegPath);
        var rs = new RegistrySecurity();
        rs.SetAccessRuleProtection(true, false);
        foreach (var w in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            rs.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(w, null), RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        k.SetAccessControl(rs);
    }

    // ================= service registration / self-heal =================
    static void RegisterService()
    {
        var bin = $"\"{InstallExe}\" --service";
        if (Run("sc.exe", "query", ServiceName).Code == 1060)
            Run("sc.exe", "create", ServiceName, "binPath=", bin, "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "KidGuard Parental Controls");
        else
            Run("sc.exe", "config", ServiceName, "binPath=", bin, "start=", "auto");
        Run("sc.exe", "description", ServiceName, "Parental controls: screen time, app and web limits. Protected by a parent PIN.");
        Run("sc.exe", "failure", ServiceName, "reset=", "86400", "actions=", "restart/1000/restart/1000/restart/1000");
        Run("sc.exe", "failureflag", ServiceName, "1");
    }

    static void HardenService() => Run("sc.exe", "sdset", ServiceName, HardSddl);

    // Defined as XML because schtasks flags cannot switch off the battery restrictions (on by default, so a laptop
    // on battery would never run the watchdog). The time limit only ends a truly hung run, which would otherwise block
    // all later ones for 72 h; it is long on purpose, a starved machine can take 20 minutes for one run.
    static void EnsureTask()
    {
        var xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers>
                <BootTrigger />
                <TimeTrigger>
                  <Repetition><Interval>PT1M</Interval></Repetition>
                  <StartBoundary>2000-01-01T00:00:00</StartBoundary>
                </TimeTrigger>
              </Triggers>
              <Principals>
                <Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <StartWhenAvailable>true</StartWhenAvailable>
                <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
              </Settings>
              <Actions Context="System">
                <Exec><Command>{SecurityElement.Escape(InstallExe)}</Command><Arguments>--watchdog</Arguments></Exec>
              </Actions>
            </Task>
            """;
        var file = Path.Combine(Store.Data, "watchdog-task.xml");   // admin/SYSTEM only folder, not %TEMP%
        try
        {
            File.WriteAllText(file, xml, Encoding.Unicode);
            var r = Run("schtasks.exe", "/create", "/tn", TaskName, "/xml", file, "/f");
            if (r.Code != 0) Store.Log("Watchdog task could not be created: " + r.Output.Trim());
        }
        finally { try { File.Delete(file); } catch { } }
    }

    /// Keep the service running in Safe Mode too.
    public static void EnsureSafeBoot()
    {
        foreach (var kind in new[] { "Minimal", "Network" })
        {
            try
            {
                using var k = Registry.LocalMachine.CreateSubKey($@"SYSTEM\CurrentControlSet\Control\SafeBoot\{kind}\{ServiceName}");
                if (k.GetValue("") as string != "Service") k.SetValue("", "Service");
            }
            catch { }
        }
    }

    /// Called by the service every ~5 min.
    /// Set at the very start of an authorized uninstall so watchdog and self-heal stop resurrecting the service.
    static bool Uninstalling()
    {
        try { using var k = Registry.LocalMachine.OpenSubKey(Store.RegPath); return k?.GetValue("Uninstalling") != null; } catch { return false; }
    }

    public static void SelfHeal()
    {
        if (Uninstalling()) return;
        if (Run("schtasks.exe", "/query", "/tn", TaskName).Code != 0) { Store.Log("TAMPER: watchdog task missing - recreated"); EnsureTask(); }
        HardenService();
    }

    /// Scheduled task (SYSTEM, every minute): resurrect program file, service registration and process.
    public static void Watchdog()
    {
        try
        {
            if (Uninstalling()) return;
            if (!File.Exists(InstallExe) && File.Exists(BackupExe))
            {
                Directory.CreateDirectory(InstallDir);
                File.Copy(BackupExe, InstallExe, true);
                Store.Log("TAMPER: program file missing - restored from backup");
            }
            if (!File.Exists(InstallExe)) return;   // nothing left to register (uninstalled)
            var q = Run("sc.exe", "query", ServiceName);
            if (q.Code == 1060)
            {
                Store.Log("TAMPER: service was removed - re-registering");
                RegisterService(); HardenService(); EnsureSafeBoot();
                q = Run("sc.exe", "query", ServiceName);
            }
            if (!Regex.IsMatch(q.Output, @"STATE\s*:\s*4"))
            {
                Store.Log("TAMPER: service not running - starting it");
                Run("sc.exe", "start", ServiceName);
            }
        }
        catch (Exception e) { Store.Log("Watchdog error: " + e.Message); }
    }

    // ================= uninstall (runs inside the service, after PIN check) =================
    public static string UninstallFromService()
    {
        Store.Log("Uninstall requested with valid PIN");
        try { using var k = Registry.LocalMachine.CreateSubKey(Store.RegPath); k.SetValue("Uninstalling", "1"); } catch { }
        Run("schtasks.exe", "/delete", "/tn", TaskName, "/f");
        Run("sc.exe", "sdset", ServiceName, DefaultSddl);
        Enforcer.EnforceHosts(true);
        Enforcer.EnforceBrowserPolicies(false);
        WebServer.Remove();
        Enforcer.SetLogonNotice(null);
        foreach (var kind in new[] { "Minimal", "Network" })
            try { Registry.LocalMachine.DeleteSubKey($@"SYSTEM\CurrentControlSet\Control\SafeBoot\{kind}\{ServiceName}", false); } catch { }
        // The service must really be gone before the tombstone (registry key) is deleted: a still-running service would see
        // the tombstone vanish plus a missing service entry and heal itself back. So: stop, wait, kill the process if it
        // survived, delete, remove folders (twice: the exe may still be locked the first time), and only then the key.
        var cmd = $"/c ping -n 4 127.0.0.1 >nul & sc.exe stop {ServiceName} & ping -n 6 127.0.0.1 >nul" +
                  $" & taskkill /f /fi \"SERVICES eq {ServiceName}\" >nul 2>&1 & ping -n 3 127.0.0.1 >nul & sc.exe delete {ServiceName}" +
                  $" & rmdir /s /q \"{InstallDir}\" & rmdir /s /q \"{Store.Data}\" & ping -n 4 127.0.0.1 >nul" +
                  $" & rmdir /s /q \"{InstallDir}\" & rmdir /s /q \"{Store.Data}\" & reg delete HKLM\\{Store.RegPath} /f";
        Process.Start(new ProcessStartInfo("cmd.exe", cmd) { UseShellExecute = false, CreateNoWindow = true });
        return "Uninstalling. Boot hardening (if you used --harden-boot) is not reverted: run 'reagentc /enable' yourself.";
    }
}
