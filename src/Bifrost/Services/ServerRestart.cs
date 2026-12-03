using System.Security.Claims;
using Bifrost.Models;
using Microsoft.AspNetCore.Hosting.Server;

namespace Bifrost.Services;

public sealed class ServerRestart(IHostApplicationLifetime lifetime, SecureSettings settings, AccessMode access,
    IConfiguration config, TimeProvider clock) : BackgroundService
{
    private readonly object gate = new();
    private readonly TaskCompletionSource requested = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public string Instance { get; } = Guid.NewGuid().ToString("N");
    public bool Pending => requested.Task.IsCompleted;
    public bool RestartApplication { get; private set; }

    public static bool ManagedByIis(IServer server) => server.GetType().FullName == "Microsoft.AspNetCore.Server.IIS.Core.IISHttpServer" ||
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_PORT")) &&
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_TOKEN"));

    public void Request(ClaimsPrincipal user, string? instance, long revision, string? confirmation)
    {
        if (!SettingsCatalog.Allowed(user, access, config)) throw new SettingsException("Bifrost.Admin access is required.");
        if (instance != Instance || confirmation != "RESTART") throw new SettingsException("Reload Settings and confirm this Bifrost restart.");
        lock (gate)
        {
            if (Pending || lifetime.ApplicationStopping.IsCancellationRequested) throw new SettingsException("A restart or shutdown is already in progress. Wait for Bifrost to return.");
            settings.RecordRestart(user, revision);
            requested.SetResult();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await requested.Task.WaitAsync(stoppingToken);
            // Let the confirmation response reach the browser before draining the application.
            await Task.Delay(TimeSpan.FromSeconds(2), clock, stoppingToken);
            RestartApplication = true;
            lifetime.StopApplication();
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }
}
