using Microsoft.Extensions.Hosting;

namespace KidGuard;

public sealed class Guard : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        Store.Load();
        Store.Log("Service started");
        Enforcer.Init();
        WebServer.Apply();
        _ = Task.Run(() => PipeServer.RunAsync(ct), ct);
        while (!ct.IsCancellationRequested)
        {
            try { Enforcer.Tick(); } catch (Exception e) { Store.Log("ERROR: " + e); }
            try { await Task.Delay(2000, ct); } catch (OperationCanceledException) { break; }
        }
        Store.Log("Service stopping (stop signal received)");
        Store.SaveUsage();
        Store.FlushHistory(true);
    }
}
