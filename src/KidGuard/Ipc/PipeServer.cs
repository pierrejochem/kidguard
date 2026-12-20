using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace KidGuard;

/// Admin-only named pipe. Standard users cannot even open it; admins must also know the PIN.
public static class PipeServer
{
    public const string Name = "KidGuard";

    public static async Task RunAsync(CancellationToken ct)
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));

        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 8192, 8192, sec);
                await server.WaitForConnectionAsync(ct);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(10_000);
                using var reader = new StreamReader(server, Encoding.UTF8, false, 4096, leaveOpen: true);
                var line = await reader.ReadLineAsync(cts.Token);
                Response resp;
                try
                {
                    var req = JsonSerializer.Deserialize<Request>(line ?? "");
                    resp = req == null ? new Response(false, "Bad request") : Commands.Execute(req);
                }
                catch (Exception e) { resp = new Response(false, "Error: " + e.Message); }
                var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp) + "\n");
                await server.WriteAsync(bytes, ct);
                await server.FlushAsync(ct);
                try { server.WaitForPipeDrain(); } catch { }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception e)
            {
                Store.Log("pipe error: " + e.Message);
                try { await Task.Delay(1000, ct); } catch { break; }
            }
        }
    }
}
