using System.Net;
using System.Net.Sockets;

namespace VPNDetection;

/// <summary>The bogon check, without a client to hand.</summary>
/// <remarks>
/// C# cannot carry a static and an instance method of the same signature on one type, so the
/// standalone form needs its own class. <see cref="VpnDetectionClient.IsBogon"/> is the same check
/// on the client the README teaches, since a caller usually holds one already.
/// </remarks>
public static class Bogon
{
    /// <summary>
    /// Whether an address is a bogon: private, loopback, link-local, documentation, multicast or
    /// otherwise not routable on the public internet, including the IPv6 equivalents and the 6to4
    /// and Teredo ranges that wrap them.
    /// </summary>
    /// <remarks>
    /// These can never be VPN or proxy infrastructure, so the client answers them itself and they
    /// never cost a request. An IPv6 zone (<c>fe80::1%eth0</c>) is ignored. Anything that is not an
    /// address at all is false, a bare number (<c>9009</c>), a short form (<c>10.1</c>) and an empty
    /// zone (<c>fe80::1%</c>) included: this is a classification, not a validator.
    /// </remarks>
    public static bool IsBogon(string ip)
    {
        if (string.IsNullOrEmpty(ip))
        {
            return false;
        }
        ip = Unzoned(ip);
        // A % that was not cut follows no zone, and .NET's parser takes an empty one.
        if (ip.Contains('%', StringComparison.Ordinal))
        {
            return false;
        }
        ip = Unmapped(ip);
        // Routing on the colon rather than on the parsed family: what is left with one is IPv6,
        // the IPv4-compatible ::a.b.c.d included, which stays inside ::/96.
        if (ip.Contains(':', StringComparison.Ordinal))
        {
            if (!IPAddress.TryParse(ip, out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
            var addr6 = ToUInt128(v6);
            foreach (var range in V6)
            {
                if ((addr6 & range.Mask) == range.Net)
                {
                    return true;
                }
            }
            return false;
        }

        if (!IsDottedQuad(ip) || !IPAddress.TryParse(ip, out var v4) || v4.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }
        var addr4 = ToUInt32(v4);
        foreach (var range in V4)
        {
            if ((addr4 & range.Mask) == range.Net)
            {
                return true;
            }
        }
        return false;
    }

    // Four decimal parts with no leading zero, the one spelling of IPv4 the API reads. .NET's parser
    // also takes 9009, 10.1 and 1.2.3 as addresses, and reads a part with a leading zero as octal.
    private static bool IsDottedQuad(string ip)
    {
        var parts = ip.Split('.');
        return parts.Length == 4 && parts.All(part =>
            part.Length is >= 1 and <= 3 && part.All(char.IsAsciiDigit) && (part.Length == 1 || part[0] != '0'));
    }

    /// <summary>
    /// Whether a text is an address as the API reads one, which is narrower than .NET's parser: that
    /// also takes brackets, a port, a zone, <c>8.8.8</c> as 8.8.0.8 and a leading zero as octal.
    /// </summary>
    internal static bool IsAddress(string ip)
        => (ip.Contains(':', StringComparison.Ordinal) ? ip.All(IsAddressChar) : IsDottedQuad(ip))
            && IPAddress.TryParse(ip, out _);

    /// <summary>
    /// The IPv4 address an IPv4-mapped IPv6 address (<c>::ffff:a.b.c.d</c>, in any spelling)
    /// carries, and any other string as given.
    /// </summary>
    /// <remarks>
    /// A server listening on <c>::</c> sees every IPv4 visitor in that form, which read whole is
    /// inside <c>::ffff:0:0/96</c>, so judging it whole would answer every such visitor locally as a
    /// bogon. <c>::a.b.c.d</c> is IPv4-compatible rather than mapped, and stays IPv6.
    /// </remarks>
    internal static string Unmapped(string ip)
        => ip.Contains(':', StringComparison.Ordinal)
            && IPAddress.TryParse(ip, out var addr)
            && addr.IsIPv4MappedToIPv6
                ? addr.MapToIPv4().ToString()
                : ip;

    /// <summary>
    /// The address a lookup works on: <see cref="Unmapped"/>, but a zoned bogon as it was passed,
    /// since it is answered locally under the caller's own text.
    /// </summary>
    internal static string AsLookedUp(string ip)
    {
        // A % that cuts nothing off leaves a text that is no address, so it is not read as one.
        if (Unzoned(ip) == ip)
        {
            return ip.Contains('%', StringComparison.Ordinal) ? ip : Unmapped(ip);
        }
        return IsBogon(ip) ? ip : Unmapped(ip);
    }

    // A zone names one of the caller's interfaces and is no part of the address. It is cut from the
    // text, since .NET's parser looks a named one up on this machine. It follows an address holding a
    // colon and is never empty; any other string is as given.
    internal static string Unzoned(string ip)
    {
        var at = ip.IndexOf('%', StringComparison.Ordinal);
        if (at < 0 || at == ip.Length - 1 || !ip.AsSpan(0, at).Contains(':'))
        {
            return ip;
        }
        // .NET also reads [address], port and all, where the zone ends at the bracket.
        var close = ip[0] == '[' ? ip.IndexOf(']', at) : -1;
        if (close == at + 1)
        {
            return ip;
        }
        return close < 0 ? ip[..at] : ip[..at] + ip[close..];
    }

    /// <summary>
    /// An IPv6 address as one text, whatever its spelling, and any other string as given.
    /// </summary>
    /// <remarks>
    /// <c>2606:4700:4700:0:0:0:0:1111</c> and <c>2606:4700:4700::1111</c> are one address, which
    /// the cache and the shared requests would otherwise count as two. A bracket, a zone or a
    /// prefix length is no spelling of an address to the API, so a string with one is left for it
    /// to refuse. <see cref="IPAddress.ToString()"/> writes RFC 5952 text but for an embedded IPv4
    /// address (<c>::1.2.3.4</c>), which it spells the same way every time.
    /// </remarks>
    internal static string Canonical(string ip)
        => ip.Contains(':', StringComparison.Ordinal)
            && ip.All(IsAddressChar)
            && IPAddress.TryParse(ip, out var addr)
            && addr.AddressFamily == AddressFamily.InterNetworkV6
                ? addr.ToString()
                : ip;

    private static bool IsAddressChar(char c)
        => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F' or ':' or '.';

    /// <summary>
    /// The one text a public address is sent as, and null for a bogon, a zoned address or any
    /// other text.
    /// </summary>
    internal static string? PublicAddress(string ip)
    {
        // .NET's parser also reads brackets, a zone and short forms (8.8.8 as 8.8.0.8).
        if (!ip.All(IsAddressChar))
        {
            return null;
        }
        var sent = Canonical(Unmapped(ip));
        return IPAddress.TryParse(sent, out var address) && address.ToString() == sent && !IsBogon(sent)
            ? sent
            : null;
    }

    // Parsed on first use rather than at load: a consumer that never looks up an address should
    // not pay for the table.
    private static readonly Range32[] V4 = Bogons.V4.Select(ParseV4).ToArray();
    private static readonly Range128[] V6 = Bogons.V6.Select(ParseV6).ToArray();

    private readonly record struct Range32(uint Net, uint Mask);

    private readonly record struct Range128(UInt128 Net, UInt128 Mask);

    private static Range32 ParseV4(string cidr)
    {
        var (net, bits) = SplitCidr(cidr);
        var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
        return new Range32(ToUInt32(IPAddress.Parse(net)) & mask, mask);
    }

    private static Range128 ParseV6(string cidr)
    {
        var (net, bits) = SplitCidr(cidr);
        var mask = bits == 0 ? UInt128.Zero : UInt128.MaxValue << (128 - bits);
        return new Range128(ToUInt128(IPAddress.Parse(net)) & mask, mask);
    }

    private static (string Net, int Bits) SplitCidr(string cidr)
    {
        var slash = cidr.IndexOf('/', StringComparison.Ordinal);
        return (cidr[..slash], int.Parse(cidr[(slash + 1)..]));
    }

    private static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    private static UInt128 ToUInt128(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        UInt128 value = 0;
        foreach (var b in bytes)
        {
            value = (value << 8) | b;
        }
        return value;
    }
}
