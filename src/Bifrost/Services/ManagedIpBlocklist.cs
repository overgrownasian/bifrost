using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bifrost.Models;

namespace Bifrost.Services;

public sealed record ManagedIpEntry(string Address, string Note);
public sealed record ManagedIpList(IReadOnlyList<ManagedIpEntry> Entries, string Text, string Version)
{
    public IReadOnlyList<string> Addresses => Entries.Select(entry => entry.Address).ToArray();
}

public sealed class ManagedIpBlocklist(string directory)
{
    public const string FeedPath = "/feeds/blocklist.txt";
    public const int MaxEntries = 10000;
    public const int MaxInputLength = 32768;
    public const int MaxNoteLength = 1000;
    private const int MaxFileBytes = 16 * 1024 * 1024;
    private readonly object gate = new();
    private readonly string file = Path.Combine(directory, "managed-ip-blocklist.json");
    private sealed record SavedList(int SchemaVersion, ManagedIpEntry[] Entries);

    public static string CanonicalIp(string? value)
    {
        var text = value?.Trim() ?? "";
        if (InvestigationSearch.ValidationError(text, InvestigationKind.IP) is not null)
            throw new FormatException("Enter IPv4 or IPv6 addresses, one per line. URLs, ports, CIDRs and ranges are not accepted.");
        var ip = IPAddress.Parse(text);
        return (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
    }

    private static string Note(string? value)
    {
        if (value is not null && (value.Length > MaxNoteLength || value.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'))))
            throw new FormatException($"Private notes can contain up to {MaxNoteLength:N0} characters, without control characters other than line breaks and tabs.");
        return value?.Trim() ?? "";
    }

    private static ManagedIpList Snapshot(IEnumerable<ManagedIpEntry> entries)
    {
        var values = entries.OrderBy(entry => entry.Address, StringComparer.Ordinal).ToArray();
        if (values.Length > MaxEntries) throw new FormatException($"The blocklist supports up to {MaxEntries:N0} addresses.");
        if (values.Select(entry => entry.Address).Distinct(StringComparer.Ordinal).Count() != values.Length) throw new FormatException("The saved blocklist contains duplicate addresses.");
        var text = values.Length == 0 ? "" : string.Join('\n', values.Select(entry => entry.Address)) + "\n";
        // Version includes private notes; the EDL text deliberately contains addresses only.
        return new(Array.AsReadOnly(values), text, Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new SavedList(1, values)))));
    }

    public ManagedIpList Read()
    {
        lock (gate)
        {
            try
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                if (stream.Length > MaxFileBytes) throw new FormatException("The saved blocklist is too large.");
                using var reader = new StreamReader(stream, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
                var saved = JsonSerializer.Deserialize<SavedList>(reader.ReadToEnd());
                if (saved is null || saved.SchemaVersion != 1 || saved.Entries is null || saved.Entries.Length > MaxEntries || saved.Entries.Any(entry => entry is null))
                    throw new FormatException("The saved blocklist format is invalid.");
                return Snapshot(saved.Entries.Select(entry => new ManagedIpEntry(CanonicalIp(entry.Address), Note(entry.Note))));
            }
            catch (FileNotFoundException) { return Snapshot([]); }
            catch (DirectoryNotFoundException) { return Snapshot([]); }
            catch (DecoderFallbackException) { throw new FormatException("The saved blocklist must be a UTF-8 text file."); }
            catch (JsonException) { throw new FormatException("The saved blocklist could not be read."); }
        }
    }

    public int Add(string? input, string? note = null)
    {
        if (string.IsNullOrWhiteSpace(input) || input.Length > MaxInputLength)
            throw new FormatException($"Enter at least one IP address, up to {MaxInputLength:N0} characters.");
        var added = input.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Where(line => !string.IsNullOrWhiteSpace(line)).Select(CanonicalIp).Distinct(StringComparer.Ordinal).ToArray();
        var privateNote = Note(note);
        lock (gate)
        {
            Directory.CreateDirectory(directory);
            // The file lock also protects overlapping IIS worker processes during recycling.
            using var fileLock = new FileStream(Path.Combine(directory, "write.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var current = Read();
            var existing = current.Addresses.ToHashSet(StringComparer.Ordinal);
            var next = Snapshot(current.Entries.Concat(added.Where(ip => !existing.Contains(ip)).Select(ip => new ManagedIpEntry(ip, privateNote))));
            var count = next.Addresses.Count - current.Addresses.Count;
            if (count > 0) Write(next);
            return count;
        }
    }

    public void Remove(string? address, string? version)
    {
        var ip = CanonicalIp(address);
        lock (gate)
        {
            Directory.CreateDirectory(directory);
            using var fileLock = new FileStream(Path.Combine(directory, "write.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var current = Read();
            if (version != current.Version) throw new InvalidOperationException("The blocklist changed. Reload this page before removing an address.");
            if (!current.Addresses.Contains(ip)) throw new InvalidOperationException("This address is no longer in the blocklist.");
            Write(Snapshot(current.Entries.Where(entry => entry.Address != ip)));
        }
    }

    public void UpdateNote(string? address, string? note, string? version)
    {
        var ip = CanonicalIp(address);
        var privateNote = Note(note);
        lock (gate)
        {
            Directory.CreateDirectory(directory);
            using var fileLock = new FileStream(Path.Combine(directory, "write.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var current = Read();
            if (version != current.Version) throw new InvalidOperationException("The blocklist changed. Reload this page before editing a note.");
            if (!current.Addresses.Contains(ip)) throw new InvalidOperationException("This address is no longer in the blocklist.");
            Write(Snapshot(current.Entries.Select(entry => entry.Address == ip ? entry with { Note = privateNote } : entry)));
        }
    }

    private void Write(ManagedIpList list)
    {
        var json = JsonSerializer.Serialize(new SavedList(1, list.Entries.ToArray()), new JsonSerializerOptions { WriteIndented = true });
        if (Encoding.UTF8.GetByteCount(json) > MaxFileBytes)
            throw new FormatException("The blocklist exceeds its storage limit. Shorten private notes or remove unused entries.");
        var temporary = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, json, new UTF8Encoding(false));
            File.Move(temporary, file, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
                try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    public static IResult Feed(ManagedIpBlocklist list, AccessMode access)
    {
        if (access.LocalDemo) return Results.NotFound();
        try { return Results.Text(list.Read().Text, "text/plain", Encoding.UTF8); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or FormatException)
        { return Results.Text("Blocklist unavailable.\n", "text/plain", Encoding.UTF8, StatusCodes.Status503ServiceUnavailable); }
    }
}
