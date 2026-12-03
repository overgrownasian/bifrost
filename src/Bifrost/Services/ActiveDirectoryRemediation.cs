using System.Diagnostics;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public interface IActiveDirectoryLookup
{
    Task<RemediationDirectoryStatus> Lookup(string account, CancellationToken ct);
}

public sealed class ActiveDirectoryRemediation(IConfiguration config, IWebHostEnvironment environment) : IRemediationDirectory, IActiveDirectoryLookup
{
    public string Provider => "Active Directory";
    private sealed record Reply(RemediationAccount? Account, string? Status, string Message, DateTimeOffset? PasswordChangedAt);
    private async Task<Reply> Run(string login, string action, string? id, string? sid, string? password, CancellationToken ct)
    {
        var server = config["Remediation:ActiveDirectory:Server"];
        var searchBase = config["Remediation:ActiveDirectory:SearchBase"];
        if (!config.GetValue("Remediation:ActiveDirectory:Enabled", true)) throw new RemediationException("On-premises AD remediation is disabled.");
        if (!OperatingSystem.IsWindows() || Uri.CheckHostName(server ?? "") != UriHostNameType.Dns || string.IsNullOrWhiteSpace(searchBase))
            throw new RemediationException("Configure a domain controller and permitted search base on the domain-connected Windows host. Bifrost's Windows process identity needs delegated AD rights.");
        var start = new ProcessStartInfo {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-File", Path.Combine(environment.ContentRootPath, "Remediation", "ActiveDirectory.ps1") }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new RemediationException("The AD connector could not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(40));
        try
        {
            // Secrets travel only over stdin, never command-line arguments or temporary files.
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.StandardInput.WriteAsync(JsonSerializer.Serialize(new { login, action, id, sid, password, server, searchBase }).AsMemory(), timeout.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
            var text = await output;
            await errors; // Provider errors are intentionally not displayed or logged.
            if (process.ExitCode != 0 || text.Length > 32768) throw new RemediationException("The AD connector failed. Check its module, Windows process identity's AD access and execution policy.");
            return JsonSerializer.Deserialize<Reply>(text, new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? throw new JsonException();
        }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
    }
    public async Task<RemediationDirectoryStatus> Lookup(string account, CancellationToken ct)
    {
        if (!config.GetValue("Remediation:ActiveDirectory:Enabled", true)) return new(Provider, null, "AD remediation is not enabled.", State: "NotConfigured");
        var reply = await Run(account, "Read", null, null, null, ct);
        return new(Provider, reply.Account, reply.Message, State: reply.Status == "NotFound" ? "NotFound" : reply.Account is null ? "Error" : "Unknown");
    }
    public async Task<RemediationResult> Execute(RemediationAccount account, string action, string? password, CancellationToken ct)
    {
        if (action is not ("ResetPassword" or "Disable" or "Enable")) throw new RemediationException("AD has no equivalent of cloud session-token revocation.");
        if (action == "ResetPassword" && !RemediationRules.Password(password)) throw new RemediationException("Enter a 16–128 character temporary password.");
        if (string.IsNullOrWhiteSpace(account.Sid)) throw new RemediationException("The confirmed AD account has no SID. Load account status and prepare the action again.");
        var reply = await Run(account.Login, action, account.Id, account.Sid, password, ct);
        return new(Provider, reply.Status ?? "Unknown", reply.Message, reply.PasswordChangedAt);
    }
}
