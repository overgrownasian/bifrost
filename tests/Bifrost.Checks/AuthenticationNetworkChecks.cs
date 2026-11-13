using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class AuthenticationNetworkChecks
{
    public static readonly string[] Ranges = ["205.124.0.0/16", "205.127.0.0/16", "204.113.154.0/23", "204.113.253.0/24"];
    public static async Task Run(Action<bool, string> check)
    {
        var folder = Path.Combine(Path.GetTempPath(), "bifrost-network-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "networks.json");
            var networks = new AuthenticationNetworks(path, Ranges);
            SecurityEvent Event(string? ip, bool authentication = true) => new("test", DateTimeOffset.UtcNow, "Sign-in", "Original summary", "low", "endpoint_data", false,
                "alex@example.com", ["8.8.8.8"], [], JsonSerializer.SerializeToElement(new { untouched = true }))
                { IsAuthentication = authentication, SourceIps = ip is null ? [] : [ip] };
            InvestigationResult Result(params SecurityEvent[] events) => new("alex@example.com", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false, events, [], events.Length);
            SecurityEvent Assess(string? ip) => networks.Assess(Result(Event(ip))).Events.Single();
            foreach (var ip in new[] { "205.124.0.0", "205.124.255.255", "205.127.0.0", "205.127.255.255", "204.113.154.0", "204.113.155.255", "204.113.253.0", "204.113.253.255" })
                check(Assess(ip).AuthenticationNetwork?.Status == "expected" && Assess(ip).OutsideAuthenticationIps.Count == 0, "CIDR boundary is expected: " + ip);
            check(new[] { "205.123.255.255", "205.125.0.0", "205.126.255.255", "205.128.0.0", "204.113.153.255", "204.113.156.0", "204.113.252.255", "204.113.254.0", "2001:4860:4860::8888" }
                .All(ip => Assess(ip).AuthenticationNetwork?.Status == "outside" && Assess(ip).OutsideAuthenticationIps.Single() == ip),
                "adjacent public IPv4 ranges and unlisted public IPv6 authentication addresses remain outside");
            check(new[] { "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00::1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "::ffff:10.1.2.3", "192.0.2.1" }
                .All(ip => Assess(ip).SourceNetwork?.Status == "non-public" && Assess(ip).OutsideSourceIps.Count == 0),
                "private and special-use source IPs do not establish an outside-network origin");
            check(Assess("::ffff:205.127.85.203").AuthenticationNetwork?.Addresses.Single().MatchedRange == "205.127.0.0/16",
                "IPv4-mapped IPv6 authentication addresses match the configured IPv4 network");
            check(Assess(null).AuthenticationNetwork?.Status == "unknown" && Assess("not-an-ip").OutsideAuthenticationIps.Count == 0,
                "missing or invalid authentication IPs remain unknown rather than being marked outside");
            var nonAuth = networks.Assess(Result(Event("8.8.8.8", false))).Events.Single();
            check(nonAuth.SourceNetwork?.Status == "outside" && nonAuth.OutsideSourceIps.Single() == "8.8.8.8" &&
                nonAuth.AuthenticationNetwork is null && nonAuth.OutsideAuthenticationIps.Count == 0,
                "ordinary activity with a public source IP is assessed without becoming authentication evidence");
            check(networks.Assess(Result(Event("8.8.8.8", false) with { IsSnapshot = true })).Events.Single().SourceNetwork is null &&
                networks.Assess(Result(Event(null, false))).Events.Single().OutsideSourceIps.Count == 0,
                "inventory and unrelated IPs cannot create an outside-source match");
            var expected = Assess("205.127.85.203");
            check(expected.AuthenticationNetwork?.Status == "expected" && expected.Ips.Single() == "8.8.8.8" && !expected.IsDetection && expected.Severity == "low" &&
                expected.Raw.GetProperty("untouched").GetBoolean(), "network checks use authentication source IPs and preserve other IPs, severity, detections and raw evidence");

            foreach (var text in new[] { "", " , ; ", "not-a-range", "205.127.1.2/16", "205.127.0.0/33", "2001:db8::/129", "205.127.0.0/16\ninvalid", new string('x', 8193) })
            {
                try { AuthenticationNetworks.Parse(text); throw new Exception("Accepted invalid network configuration"); }
                catch (FormatException) { }
            }
            check(AuthenticationNetworks.Parse("205.127.0.0/16\n205.127.0.0/16, 204.113.154.0/23").Length == 2,
                "CIDR validation rejects malformed or non-network addresses and canonicalizes duplicate entries");
            var originalVersion = networks.Current.Version;
            await networks.SaveAsync(string.Join('\n', Ranges.Append("2001:db8::/32")), originalVersion, default);
            check(Assess("2001:db8::1").AuthenticationNetwork?.Status == "expected" && networks.Current.Version != originalVersion,
                "saved IPv6 ranges apply immediately to new assessments");
            var reloaded = new AuthenticationNetworks(path, ["1.1.1.0/24"]);
            check(reloaded.Current.Version == networks.Current.Version && reloaded.Current.Ranges.SequenceEqual(networks.Current.Ranges),
                "saved network settings survive restarts and override deployment defaults");
            var saved = File.ReadAllText(path);
            try { await networks.SaveAsync("invalid", networks.Current.Version, default); throw new Exception("Expected validation failure"); }
            catch (FormatException) { }
            try { await networks.SaveAsync("1.1.1.0/24", originalVersion, default); throw new Exception("Expected edit conflict"); }
            catch (InvalidOperationException) { }
            check(File.ReadAllText(path) == saved && networks.Current.Version == reloaded.Current.Version,
                "invalid or stale edits leave both the active and persisted network list unchanged");

            var blockedPath = Path.Combine(folder, "directory-instead-of-file"); Directory.CreateDirectory(blockedPath);
            var blocked = new AuthenticationNetworks(blockedPath, Ranges);
            try { await blocked.SaveAsync("1.1.1.0/24", blocked.Current.Version, default); throw new Exception("Expected persistence failure"); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            check(blocked.Current.Ranges.SequenceEqual(Ranges), "a failed file save cannot replace the active network policy");
            File.WriteAllText(path, "invalid JSON");
            var corrupted = new AuthenticationNetworks(path, Ranges);
            var unavailable = corrupted.Assess(Result(Event("8.8.8.8")));
            check(unavailable.NetworkPolicyWarning is not null && unavailable.Events.Single().AuthenticationNetwork?.Status == "unavailable" && unavailable.Events.Single().OutsideAuthenticationIps.Count == 0,
                "unreadable saved configuration is explicit and never silently falls back to an expected result");
            await corrupted.SaveAsync(string.Join('\n', Ranges), corrupted.Current.Version, default);
            check(corrupted.Current.Error is null, "Connections can repair unreadable saved network settings");

            SecurityEvent Normalize(object payload, string source = "endpoint_data") => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(payload), source, new());
            var microsoft = Normalize(new { parser = "azure_auditlogs_signins", ipAddress = "205.127.85.203", destination_address = "8.8.8.8", status = new { errorCode = 70016 } });
            var graph = Normalize(new { ipAddress = "::ffff:205.127.85.203", status = new { errorCode = 0 } }, "microsoft_graph");
            var office = Normalize(new { event_type = "office365_events", Operation = "UserLoginFailed", ClientIP = "198.51.100.3:5000" });
            var embeddedIp = Normalize(new { parser = "azure_auditlogs_signins", source_ip_address = "205.127.85.203",
                message_raw = JsonSerializer.Serialize(new { ipAddress = "198.51.100.3", status = new { errorCode = 0 } }) });
            check(microsoft.IsAuthentication && graph.IsAuthentication && office.IsAuthentication && microsoft.AuthenticationIps.Single() == "205.127.85.203" &&
                graph.AuthenticationIps.Single() == "205.127.85.203" && office.AuthenticationIps.Single() == "198.51.100.3",
                "Microsoft native, pending and unified-audit sign-ins identify only their authentication source address");
            check(embeddedIp.AuthenticationIps.Single() == "198.51.100.3", "native authentication IP takes precedence over a collector source-address fallback");
            var google = Normalize(new { event_type = "google_workspace", ipAddress = "205.127.85.203", events = new[] { new { name = "login_success", type = "login" } } });
            var logout = Normalize(new { event_type = "google_workspace", ipAddress = "8.8.8.8", events = new[] { new { name = "logout", type = "login" } } });
            var file = Normalize(new { event_type = "office365_events", Operation = "FileAccessed", ClientIP = "8.8.8.8" });
            check(google.IsAuthentication && google.AuthenticationIps.Single() == "205.127.85.203" && !logout.IsAuthentication && !file.IsAuthentication &&
                networks.Assess(Result(logout, file)).Events.All(e => e.OutsideSourceIps.Single() == "8.8.8.8" && e.AuthenticationIps.Count == 0),
                "Google logout and Microsoft 365 file activity use their explicit source IP without being classified as sign-ins");
            var auditRaw = JsonSerializer.SerializeToElement(new { parser = "azure_auditlogs_directory_audits", source_ip_address = "205.127.85.203",
                message_raw = JsonSerializer.Serialize(new { activityDisplayName = "Consent to application", category = "ApplicationManagement", result = "success",
                    activityDateTime = "2026-11-12T16:55:05.1185804Z", loggedByService = "Core Directory",
                    initiatedBy = new { user = new { userPrincipalName = "alex@example.com", displayName = "Azure ESTS Service", ipAddress = "135.232.161.108" } },
                    targetResources = new[] { new { displayName = "Bifrost", type = "ServicePrincipal" } } }) });
            var audit = networks.Assess(Result(EventNormalizer.Normalize(auditRaw, "endpoint_data", new()))).Events.Single();
            check(audit.Title.StartsWith("Consent to application: Bifrost") && audit.SourceIps.Single() == "135.232.161.108" &&
                audit.OutsideSourceIps.Single() == "135.232.161.108" && !audit.IsAuthentication && audit.OutsideAuthenticationIps.Count == 0 &&
                audit.Raw.GetRawText() == auditRaw.GetRawText() && !audit.IsDetection && audit.Facts.Any(f => f.Label == "Initiator display name" && f.Value == "Azure ESTS Service"),
                "Bifrost consent directory audit is outside by native initiator IP, preserves attribution and never becomes a sign-in or detection");
            var missingActorIp = Normalize(new { parser = "azure_auditlogs_directory_audits", activityDisplayName = "Consent to application", source_ip_address = "8.8.8.8" });
            check(networks.Assess(Result(missingActorIp)).Events.Single().SourceNetwork?.Status == "unknown",
                "directory audit without an initiator IP does not substitute the collector address");
            SecurityEvent Firewall(string source, string destination) => Normalize(new { source_address = source, destination_address = destination, action = "Allow" }, "firewall");
            var routes = networks.Assess(Result(Firewall("10.1.2.3", "8.8.8.8"), Firewall("205.127.85.203", "8.8.8.8"), Firewall("8.8.8.8", "10.1.2.3"))).Events;
            check(routes[0].OutsideSourceIps.Count == 0 && routes[1].OutsideSourceIps.Count == 0 && routes[2].OutsideSourceIps.Single() == "8.8.8.8" &&
                routes.All(e => e.AuthenticationIps.Count == 0), "firewall outside filter uses the connection source rather than the public destination");
            var translated = Normalize(new { message_raw = "CEF:0|Palo Alto Networks|PAN-OS|11.2|end|TRAFFIC|1|src=10.1.2.3 dst=8.8.8.8 sourceTranslatedAddress=1.1.1.1 act=allow" }, "firewall");
            check(networks.Assess(Result(translated)).Events.Single().OutsideSourceIps.Count == 0 && translated.SourceIps.Single() == "10.1.2.3",
                "firewall NAT and destination addresses remain context rather than event origins");
            File.WriteAllText(path, "invalid JSON");
            var noPolicy = new AuthenticationNetworks(path, Ranges).Assess(Result(audit));
            check(noPolicy.Events.Single().SourceNetwork?.Status == "unavailable" && noPolicy.Events.Single().OutsideSourceIps.Count == 0,
                "unavailable policy clears prior outside assessments for ordinary activity");
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
