namespace Bifrost.Services;

public sealed record ServerStorage(string Directory)
{
    public static ServerStorage FromConfiguration(IConfiguration configuration, IHostEnvironment environment)
    {
        var configured = configuration["Storage:DataDirectory"];
        if (string.IsNullOrWhiteSpace(configured))
        {
            if (environment.IsProduction())
                throw new InvalidOperationException("Set Storage:DataDirectory to a permanent directory outside the deployed application before starting Production.");
            return new(Path.GetFullPath(Path.Combine(environment.ContentRootPath, "App_Data")));
        }
        if (!Path.IsPathFullyQualified(configured))
            throw new InvalidOperationException("Storage:DataDirectory must be an absolute path.");
        var directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(configured));
        var application = Path.TrimEndingDirectorySeparator(Path.GetFullPath(environment.ContentRootPath));
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        bool Contains(string parent, string child) => parent.Equals(child, comparison) || child.StartsWith(parent + Path.DirectorySeparatorChar, comparison);
        if (directory == Path.GetPathRoot(directory) || Contains(application, directory) || Contains(directory, application))
            throw new InvalidOperationException("Storage:DataDirectory must be separate from the application directory and cannot be a drive root.");
        return new(directory);
    }
}
