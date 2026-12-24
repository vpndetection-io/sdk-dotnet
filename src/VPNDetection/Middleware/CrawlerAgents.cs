using System;

namespace VPNDetection.Middleware;

/// <summary>
/// Which <c>User-Agent</c> a middleware with <see cref="MiddlewareOptions{TRequest}.AllowBots"/> on
/// sends with a lookup: a crawler's, at most <see cref="MaxAgentsPerAddress"/> an address.
/// </summary>
public static class CrawlerAgents
{
    /// <summary>The most crawler agents one address is looked up with while it is remembered.</summary>
    public const int MaxAgentsPerAddress = 4;

    // All the API reads of an agent, in bytes of UTF-8.
    private const int MaxAgentBytes = 1024;

    /// <summary>
    /// Whether a <c>User-Agent</c> names a crawler, the only kind of agent whose verdict can be
    /// <c>verified</c> or <c>spoofed</c>. It errs toward a match, which costs a lookup.
    /// </summary>
    /// <remarks>
    /// The agent's ASCII-lowercased form (A to Z alone, never a Unicode lowercase) is searched for
    /// each crawler term as a plain substring. An absent or empty agent names none.
    /// </remarks>
    public static bool NamesCrawler(string? agent)
    {
        if (string.IsNullOrEmpty(agent))
        {
            return false;
        }
        var lower = string.Create(agent.Length, agent, static (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                var c = source[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c + ('a' - 'A')) : c;
            }
        });
        foreach (var term in Crawlers.Terms)
        {
            if (lower.Contains(term, StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    // The part of an agent the API reads, never half a character. The agent travels in the lookup's
    // URL, where a character that needs escaping takes three bytes or more, so a long one failed the
    // lookup and the request passed a condition that should have refused it.
    internal static string Cut(string agent)
    {
        var (bytes, chars) = (0, 0);
        foreach (var rune in agent.EnumerateRunes())
        {
            bytes += rune.Utf8SequenceLength;
            if (bytes > MaxAgentBytes)
            {
                break;
            }
            chars += rune.Utf16SequenceLength;
        }
        return agent[..chars];
    }
}
