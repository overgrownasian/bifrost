using System.Net;
using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class NamedNetworkChecks
{
    public static async Task Run(Action<bool, string> check)
    {
        var directory = Path.Combine(Path.GetTempPath(), "bifrost-named-network-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "networks.json");
            var legacy = JsonSerializer.Serialize(AuthenticationNetworkChecks.Ranges);
            File.WriteAllText(path, legacy);
            var networks = new AuthenticationNetworks(path, []);
            check(networks.Current.Networks.Count == 4 && networks.Current.Networks.All(n => n.IsInternal && n.Label == "Internal Address") &&
                File.ReadAllText(path) == legacy, "legacy network lists load without losing ranges, changing ownership or rewriting the file");
            NamedNetwork[] entries = [new("205.124.0.0/16", "District", true), new("205.124.110.0/24", "DMZ Network", true),
                new("205.124.110.128/25", "External partner", false), new("10.101.0.0/16", "District Office Network", true),
                new("2001:4860::/32", "External IPv6", false), new("2001:4860:4860::/48", "Internal IPv6", true)];
            await networks.SaveAsync(entries.Reverse(), networks.Current.Version, default);
            NamedNetwork? Match(string ip) => networks.Current.Match(IPAddress.Parse(ip));
            check(Match("205.124.110.127")?.Label == "DMZ Network" && Match("205.124.111.0")?.Label == "District" &&
                Match("205.124.110.128") is { Label: "External partner", IsInternal: false },
                "longest prefix picks subnet names and external exceptions independent of row order");
            check(Match("::ffff:205.124.110.1")?.Label == "DMZ Network" && Match("10.101.255.255")?.Label == "District Office Network" &&
                Match("2001:4860:4860::8888")?.IsInternal == true && Match("2001:4860:1234::1")?.IsInternal == false && Match("10.102.0.0") is null,
                "named ranges support private subnets, IPv6, mapped IPv4 and boundaries");
            var reloaded = new AuthenticationNetworks(path, ["1.1.1.0/24"]);
            check(reloaded.Current.Version == networks.Current.Version && reloaded.Current.Networks.SequenceEqual(networks.Current.Networks) &&
                JsonDocument.Parse(File.ReadAllText(path)).RootElement.GetProperty("SchemaVersion").GetInt32() == 1,
                "saving migrates to a versioned list and retains every name and classification across restart");
            var raw = JsonSerializer.SerializeToElement(new { untouched = true });
            SecurityEvent Event(string ip) => new("one", DateTimeOffset.UtcNow, "Sign-in", "Original", "low", "endpoint_data", false, "alex", [ip], [], raw)
                { IsAuthentication = true, SourceIps = [ip] };
            var result = new InvestigationResult("alex", DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow, false,
                [Event("205.124.110.1"), Event("205.124.110.200"), Event("10.101.1.1")], [], 3);
            var assessed = networks.Assess(result);
            check(assessed.Events[0].SourceNetwork?.Addresses.Single() is { NetworkLabel: "DMZ Network", NamedRange: "205.124.110.0/24", MatchedRange: "205.124.110.0/24" } &&
                assessed.Events[1].OutsideSourceIps.Single() == "205.124.110.200" && assessed.Events[1].SourceNetwork?.Addresses.Single() is { NetworkLabel: "External partner", MatchedRange: null } &&
                assessed.Events[2].OutsideSourceIps.Count == 0 && assessed.Events.All(e => e.Raw.GetRawText() == raw.GetRawText() && !e.IsDetection && e.Severity == "low"),
                "names enrich source context without suppressing external flags or changing original evidence");
            var saved = File.ReadAllText(path);
            foreach (var invalid in new NamedNetwork[][] { [], [new("8.8.8.0/24", "", true)], [new("8.8.8.0/24", new string('x',81), true)],
                [new("8.8.8.0/24", "line\nbreak", true)], [new("8.8.8.1/24", "host bits", true)], [new("8.8.8.0/24 8.8.8.0/24", "two CIDRs", true)],
                [new("8.8.8.0/24", "one", true), new("8.8.8.0/24", "two", false)], [new("::ffff:8.8.8.0/120", "mapped CIDR", true)],
                [new("2001:4860::/32", "one", true), new("2001:4860:0:0::/32", "two", false)], [new("010.0.0.0/8", "ambiguous", true)] })
            {
                try { await networks.SaveAsync(invalid, networks.Current.Version, default); throw new Exception("Accepted invalid named range"); }
                catch (FormatException) { }
            }
            check(File.ReadAllText(path) == saved && networks.Current.Version == reloaded.Current.Version,
                "invalid names, duplicate canonical networks, multiple CIDRs and ambiguous addresses cannot change saved policy");
            var previousVersion = networks.Current.Version;
            await networks.SaveAsync(entries.Select(n => n.Cidr == "205.124.110.0/24" ? n with { Label = "Renamed DMZ" } : n), previousVersion, default);
            check(networks.Current.Version != previousVersion && Match("205.124.110.1")?.Label == "Renamed DMZ", "renaming alone changes the policy version and applies immediately");
            try { await networks.SaveAsync(entries, previousVersion, default); throw new Exception("Accepted stale save"); }
            catch (InvalidOperationException) { check(true, "stale edits cannot undo renamed ranges"); }
            foreach (var malformed in new[] {
                """{"SchemaVersion":1,"Networks":[{"Cidr":"8.8.8.0/24","Label":"missing classification"}]}""",
                """{"SchemaVersion":2,"Networks":[]}""", """{"SchemaVersion":1,"Networks":[null]}""" })
            {
                File.WriteAllText(path, malformed);
                check(new AuthenticationNetworks(path, AuthenticationNetworkChecks.Ranges).Current.Error is not null,
                    "unsupported or incomplete saved network entries fail closed");
            }
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
