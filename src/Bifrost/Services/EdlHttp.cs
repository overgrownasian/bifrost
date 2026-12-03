using System.Net;
using System.Net.Sockets;

namespace Bifrost.Services;

// Administrator-selected internal hosts are supported; machine-local and metadata endpoints are not.
public static class EdlHttp
{
    private static readonly IPNetwork[] Internal = [IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("100.64.0.0/10"), IPNetwork.Parse("fc00::/7")];
    public static Uri ValidateUrl(string text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 4096 || text.Any(char.IsControl) || !Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("https" or "http") || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.IsLoopback ||
            uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            IPAddress.TryParse(uri.DnsSafeHost, out var address) && !AllowedAddress(address))
            throw new SettingsException("Enter an HTTP or HTTPS feed URL without embedded login credentials or a fragment. Loopback, link-local and metadata endpoints are not supported.");
        return uri;
    }
    public static bool AllowedAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return address.ToString() is not ("168.63.129.16" or "100.100.100.200" or "fd00:ec2::254") &&
            (Internal.Any(n => n.Contains(address)) || IpInfoService.TryPublicAddress(address.ToString(), out _));
    }
    public static SocketsHttpHandler Handler() => new()
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        ConnectTimeout = TimeSpan.FromSeconds(10), PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectCallback = async (context, ct) =>
        {
            // Connect to the validated address itself so DNS cannot change between validation and connection.
            var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
            if (addresses.Length == 0 || addresses.Any(a => !AllowedAddress(a))) throw new HttpRequestException("Unsupported EDL destination.");
            foreach (var address in addresses)
            {
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try { await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), ct); return new NetworkStream(socket, ownsSocket: true); }
                catch (SocketException) { socket.Dispose(); }
                catch { socket.Dispose(); throw; }
            }
            throw new HttpRequestException("EDL host could not be reached.");
        }
    };
    public static async Task<HttpResponseMessage> GetAsync(HttpClient client, string url, CancellationToken ct)
    {
        var uri = ValidateUrl(url);
        for (var redirects = 0; ; redirects++)
        {
            var response = await client.GetAsync(uri, ct);
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308)) return response;
            var location = response.Headers.Location; response.Dispose();
            if (redirects >= 3 || location is null) throw new HttpRequestException("EDL redirect could not be followed.");
            var next = ValidateUrl(new Uri(uri, location).AbsoluteUri);
            if (uri.Scheme == "https" && next.Scheme != "https") throw new HttpRequestException("EDL HTTPS downgrade was rejected.");
            uri = next;
        }
    }
}
