using System.Runtime.InteropServices;
using System.Security.Principal;

namespace KidGuard;

public record SessionInfo(int Id, int State, string User, string Domain);

public static class Native
{
    [StructLayout(LayoutKind.Sequential)]
    struct WTS_SESSION_INFO { public int SessionId; public IntPtr WinStationName; public int State; }

    [DllImport("wtsapi32.dll", SetLastError = true, EntryPoint = "WTSEnumerateSessionsW")]
    static extern bool WTSEnumerateSessions(IntPtr h, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
    [DllImport("wtsapi32.dll", SetLastError = true, EntryPoint = "WTSQuerySessionInformationW")]
    static extern bool WTSQuerySessionInformation(IntPtr h, int sessionId, int infoClass, out IntPtr buf, out int bytes);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSSendMessageW")]
    static extern bool WTSSendMessage(IntPtr h, int sessionId, string title, int titleLen, string msg, int msgLen,
        int style, int timeout, out int response, bool wait);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSDisconnectSession(IntPtr h, int sessionId, bool wait);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    static extern int NetLocalGroupGetMembers(string? server, string group, int level, out IntPtr buf, int prefMax,
        out int read, out int total, ref IntPtr resume);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    static extern int NetLocalGroupDelMembers(string? server, string group, int level, IntPtr buf, int count);
    [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr b);

    delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
    [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessAsUserW")]
    static extern bool CreateProcessAsUser(IntPtr token, string? app, string cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    const int WTSUserName = 5, WTSDomainName = 7;
    public const int WTSActive = 0;

    public static List<SessionInfo> Sessions()
    {
        var list = new List<SessionInfo>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var p, out int n)) return list;
        try
        {
            int sz = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (int i = 0; i < n; i++)
            {
                var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(p + i * sz);
                if (s.SessionId == 0) continue; // services session
                list.Add(new SessionInfo(s.SessionId, s.State, Query(s.SessionId, WTSUserName), Query(s.SessionId, WTSDomainName)));
            }
        }
        finally { WTSFreeMemory(p); }
        return list;
    }

    static string Query(int sid, int cls)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sid, cls, out var b, out _)) return "";
        try { return Marshal.PtrToStringUni(b) ?? ""; } finally { WTSFreeMemory(b); }
    }

    /// The timeout only applies when WTSSendMessage waits (bWait=true); with bWait=false the box stays until clicked.
    /// So wait on a background task: the caller (the 2 s tick) never blocks and the box closes after timeoutSeconds.
    public static void Notify(int sid, string title, string msg, int timeoutSeconds = 25) =>
        Task.Run(() =>
        {
            try { WTSSendMessage(IntPtr.Zero, sid, title, title.Length * 2, msg, msg.Length * 2, 0x40 /*info icon*/, timeoutSeconds, out _, true); }
            catch { }
        });

    /// Yes/No box in the child's session. Blocks until answered or timed out: never call from the 2 s tick thread.
    public static bool AskYesNo(int sid, string title, string msg, int timeoutSeconds) =>
        WTSSendMessage(IntPtr.Zero, sid, title, title.Length * 2, msg, msg.Length * 2, 0x24 /*MB_YESNO | question icon*/,
            timeoutSeconds, out int resp, true) && resp == 6 /*IDYES*/;

    /// Process ids that own at least one visible top-level window ON THE CALLING PROCESS'S DESKTOP. Only handles and owner pids
    /// are read: no titles, no text. The service (session 0) cannot see the child's desktop, so it runs this in a helper
    /// via VisibleWindowPidsInSession; the helper process (--windows) calls it directly.
    public static HashSet<int> VisibleWindowPids()
    {
        var pids = new HashSet<int>();
        EnumWindows((h, _) =>
        {
            if (IsWindowVisible(h) && GetWindowThreadProcessId(h, out uint pid) != 0) pids.Add((int)pid);
            return true;
        }, IntPtr.Zero);
        return pids;
    }

    /// Helper entry (--windows <pipe handle>): runs inside the child's session, writes the visible-window pids as one line, exits.
    public static int WindowsHelper(string pipeHandle)
    {
        using var c = new System.IO.Pipes.AnonymousPipeClientStream(System.IO.Pipes.PipeDirection.Out, pipeHandle);
        using var w = new StreamWriter(c);
        w.WriteLine(string.Join(",", VisibleWindowPids()));
        return 0;
    }

    /// Visible-window pids of one interactive session. Session 0 isolation hides the child's desktop from the service, so a
    /// short-lived copy of this exe is started with the child's own (non-elevated) token inside that session and reports back
    /// over an inherited anonymous pipe. Returns null on any failure (caller must then fail closed = count the app as visible).
    public static HashSet<int>? VisibleWindowPidsInSession(int sid, int timeoutMs = 4000)
    {
        IntPtr token = IntPtr.Zero, env = IntPtr.Zero, hProc = IntPtr.Zero;
        try
        {
            if (!WTSQueryUserToken(sid, out token)) return null;
            using var server = new System.IO.Pipes.AnonymousPipeServerStream(System.IO.Pipes.PipeDirection.In, HandleInheritability.Inheritable);
            // the exe is requireAdministrator; RunAsInvoker lets it start with the child's standard token instead of failing (error 740)
            byte[]? block = null;
            if (CreateEnvironmentBlock(out env, token, false))
            {
                var vars = new List<string>();
                for (int off = 0; ;)
                {
                    var v = Marshal.PtrToStringUni(env + off) ?? "";
                    if (v.Length == 0) break;
                    vars.Add(v); off += (v.Length + 1) * 2;
                }
                vars.RemoveAll(v => v.StartsWith("__COMPAT_LAYER=", StringComparison.OrdinalIgnoreCase));
                vars.Add("__COMPAT_LAYER=RunAsInvoker");
                block = System.Text.Encoding.Unicode.GetBytes(string.Join("\0", vars) + "\0\0");
            }
            var si = new STARTUPINFO { lpDesktop = "winsta0\\default", dwFlags = 1 /*STARTF_USESHOWWINDOW*/, wShowWindow = 0 /*SW_HIDE*/ };
            si.cb = Marshal.SizeOf<STARTUPINFO>();
            var cmd = $"\"{Environment.ProcessPath}\" --windows {server.GetClientHandleAsString()}";
            var gch = block == null ? default : GCHandle.Alloc(block, GCHandleType.Pinned);
            bool ok;
            PROCESS_INFORMATION pi;
            try
            {
                ok = CreateProcessAsUser(token, null, cmd, IntPtr.Zero, IntPtr.Zero, true,
                    0x08000400 /*CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT*/, block == null ? IntPtr.Zero : gch.AddrOfPinnedObject(),
                    null, ref si, out pi);
            }
            finally { if (block != null) gch.Free(); }
            if (!ok) return null;
            hProc = pi.hProcess; CloseHandle(pi.hThread);
            server.DisposeLocalCopyOfClientHandle();
            var read = Task.Run(() => { using var r = new StreamReader(server); return r.ReadLine(); });
            if (!read.Wait(timeoutMs)) { TerminateProcess(hProc, 1); read.Wait(1000); return null; }
            var line = read.Result;
            if (line == null) return null;
            var pids = new HashSet<int>();
            foreach (var part in line.Split(',', StringSplitOptions.RemoveEmptyEntries))
                if (int.TryParse(part, out var pid)) pids.Add(pid);
            WaitForSingleObject(hProc, 1000);
            return pids;
        }
        catch { return null; }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
            if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
            if (token != IntPtr.Zero) CloseHandle(token);
        }
    }

    public static void Disconnect(int sid) => WTSDisconnectSession(IntPtr.Zero, sid, false);

    public static SecurityIdentifier? SidOf(string account)
    {
        try { return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier)); }
        catch { return null; }
    }

    // ---------- local Administrators group (locale independent, via SIDs) ----------
    static string AdminGroupName()
    {
        var n = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
            .Translate(typeof(NTAccount)).Value;
        return n[(n.IndexOf('\\') + 1)..];
    }

    public static List<SecurityIdentifier> AdminMembers()
    {
        var res = new List<SecurityIdentifier>();
        IntPtr resume = IntPtr.Zero;
        int rc = NetLocalGroupGetMembers(null, AdminGroupName(), 0, out var buf, -1, out int read, out _, ref resume);
        if (rc != 0 && rc != 234) return res;
        try { for (int i = 0; i < read; i++) res.Add(new SecurityIdentifier(Marshal.ReadIntPtr(buf, i * IntPtr.Size))); }
        finally { NetApiBufferFree(buf); }
        return res;
    }

    public static bool RemoveAdmin(SecurityIdentifier sid)
    {
        var bin = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bin, 0);
        IntPtr sidMem = Marshal.AllocHGlobal(bin.Length), arr = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            Marshal.Copy(bin, 0, sidMem, bin.Length);
            Marshal.WriteIntPtr(arr, sidMem);
            return NetLocalGroupDelMembers(null, AdminGroupName(), 0, arr, 1) == 0;
        }
        finally { Marshal.FreeHGlobal(sidMem); Marshal.FreeHGlobal(arr); }
    }
}
