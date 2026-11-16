using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Bifrost.Services;

internal static class DetectionPayload
{
    public static JsonDocument? Read(string? information)
    {
        if (information is null || information.Length > 1024 * 1024) return null;
        var marker = information.IndexOf("Raw Message:", StringComparison.OrdinalIgnoreCase);
        if (marker < 0) return null;
        var text = information[(marker + "Raw Message:".Length)..].TrimStart();
        if (text.StartsWith("</b>", StringComparison.OrdinalIgnoreCase)) text = text[4..].TrimStart();
        if (!text.StartsWith('{')) return null;
        // Adlumin supplies JSON or Python-style data literals. Translate only literal tokens; never evaluate code.
        try
        {
            var output = new StringBuilder(text.Length);
            var depth = 0;
            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];
                if (c is '\'' or '"')
                {
                    var quote = c; var value = new StringBuilder(); var closed = false;
                    while (++i < text.Length)
                    {
                        c = text[i];
                        if (c == quote) { closed = true; break; }
                        if (char.IsControl(c)) return null;
                        if (c != '\\') { value.Append(c); continue; }
                        if (++i == text.Length) return null;
                        c = text[i];
                        if (c is 'u' or 'x')
                        {
                            var count = c == 'u' ? 4 : 2;
                            if (i + count >= text.Length || !ushort.TryParse(text.AsSpan(i + 1, count), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code)) return null;
                            value.Append((char)code); i += count;
                        }
                        else if (c is '\\' or '\'' or '"' or '/' or 'n' or 'r' or 't' or 'b' or 'f')
                            value.Append(c switch { 'n' => '\n', 'r' => '\r', 't' => '\t', 'b' => '\b', 'f' => '\f', _ => c });
                        else return null;
                    }
                    if (!closed) return null;
                    var decoded = value.ToString();
                    for (var offset = 0; offset < decoded.Length; offset++)
                        if (char.IsSurrogate(decoded[offset]) && (!char.IsHighSurrogate(decoded[offset]) ||
                            ++offset == decoded.Length || !char.IsLowSurrogate(decoded[offset]))) return null;
                    output.Append(JsonSerializer.Serialize(decoded));
                }
                else if (c is '{' or '[') { if (++depth > 64) return null; output.Append(c); }
                else if (c is '}' or ']')
                {
                    output.Append(c);
                    if (--depth == 0)
                    {
                        var suffix = text[(i + 1)..].Trim();
                        if (suffix is not ("" or ".")) return null;
                        var result = JsonDocument.Parse(output.ToString());
                        if (result.RootElement.ValueKind == JsonValueKind.Object && UniqueKeys(result.RootElement)) return result;
                        result.Dispose(); return null;
                    }
                }
                else if (char.IsAsciiLetter(c) && c is not ('e' or 'E'))
                {
                    var start = i;
                    while (i + 1 < text.Length && char.IsAsciiLetter(text[i + 1])) i++;
                    var literal = text[start..(i + 1)] switch { "None" or "null" => "null", "True" or "true" => "true", "False" or "false" => "false", _ => null };
                    if (literal is null) return null;
                    output.Append(literal);
                }
                else if (char.IsWhiteSpace(c) || char.IsAsciiDigit(c) || c is ',' or ':' or '-' or '+' or '.' or 'e' or 'E') output.Append(c);
                else return null;
            }
        }
        catch (JsonException) { }
        return null;
    }

    private static bool UniqueKeys(JsonElement value) => value.ValueKind switch {
        JsonValueKind.Object => value.EnumerateObject().Select(property => property.Name).Distinct(StringComparer.Ordinal).Count() == value.EnumerateObject().Count() &&
            value.EnumerateObject().All(property => UniqueKeys(property.Value)),
        JsonValueKind.Array => value.EnumerateArray().All(UniqueKeys), _ => true
    };
}
