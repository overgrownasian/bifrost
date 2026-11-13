using Bifrost.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

internal static class ServerStorageChecks
{
    private sealed class Host : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "Bifrost";
        public string ContentRootPath { get; set; } = Path.Combine(Path.GetTempPath(), "bifrost-deployment-check", "releases", "example");
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
    public static void Run(Action<bool, string> check)
    {
        var environment = new Host();
        ServerStorage Resolve(string? path) => ServerStorage.FromConfiguration(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Storage:DataDirectory"] = path }).Build(), environment);
        bool Rejected(string? path) { try { Resolve(path); return false; } catch (InvalidOperationException) { return true; } }
        check(Rejected(null), "production requires an explicitly configured permanent data directory");
        var data = Path.Combine(Path.GetTempPath(), "bifrost-deployment-check", "data");
        check(Resolve(data).Directory == Path.GetFullPath(data), "IIS releases use a separate permanent directory for all saved server data");
        check(Rejected("relative/data") && Rejected(Path.GetPathRoot(data)), "relative paths and drive roots cannot hold deployed server data");
        check(Rejected(environment.ContentRootPath) && Rejected(Path.Combine(environment.ContentRootPath, "App_Data")) &&
            Rejected(Path.GetDirectoryName(environment.ContentRootPath)), "configured data cannot overlap the application release directory");
        environment.EnvironmentName = "Development";
        check(Resolve(null).Directory == Path.Combine(environment.ContentRootPath, "App_Data"), "development retains its existing network settings and feed cache location");
    }
}
