using KidGuard;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

if (args.Length == 0) { Cli.Usage(); return 1; }

switch (args[0].ToLowerInvariant())
{
    case "--service":
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(o => o.ServiceName = Installer.ServiceName);
        builder.Services.AddHostedService<Guard>();
        builder.Build().Run();
        return 0;
    case "--watchdog":
        Installer.Watchdog();
        return 0;
    case "--windows":   // per-session helper started by the service (see Native.VisibleWindowPidsInSession)
        return args.Length > 1 ? Native.WindowsHelper(args[1]) : 1;
    default:
        return Cli.Run(args);
}
