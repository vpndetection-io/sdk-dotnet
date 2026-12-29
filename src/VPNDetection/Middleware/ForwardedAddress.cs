namespace VPNDetection.Middleware;

/// <summary>An address as a proxy may write it: with its port, and an IPv6 one in brackets.</summary>
internal static class ForwardedAddress
{
    // Longer than any address with a zone and a port. A visitor writes the header, at any length.
    private const int MaxChars = 512;

    /// <summary>
    /// The address in <c>a.b.c.d:port</c>, <c>[v6]:port</c> or <c>[v6]</c>, and any other string as
    /// given. A bare IPv6 address has colons of its own, so it is never cut.
    /// </summary>
    internal static string WithoutPort(string text)
    {
        if (text.Length > MaxChars)
        {
            return text;
        }
        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close < 0 || (close != text.Length - 1 && !IsPort(text.AsSpan(close + 1))))
            {
                return text;
            }
            var v6 = text[1..close];
            var bare = Bogon.Unzoned(v6);
            // A mapped one is the IPv4 address it carries, which is what the app is handed.
            return bare.Contains(':') && Bogon.IsAddress(bare) ? Bogon.AsLookedUp(v6) : text;
        }
        var colon = text.IndexOf(':');
        return colon > 0 && IsPort(text.AsSpan(colon)) && Bogon.IsAddress(text[..colon])
            ? text[..colon]
            : text;
    }

    // A colon and 1 to 5 ASCII digits.
    private static bool IsPort(ReadOnlySpan<char> text)
        => text.Length is >= 2 and <= 6 && text[0] == ':' && text[1..].IndexOfAnyExceptInRange('0', '9') < 0;
}
