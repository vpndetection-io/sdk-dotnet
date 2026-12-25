namespace VPNDetection.Middleware;

/// <summary>What a middleware attached to the request, whether or not it succeeded.</summary>
public sealed class Lookup
{
    internal Lookup(bool blocked, string? ip, Result? result, VpnDetectionException? error)
    {
        Blocked = blocked;
        Ip = ip;
        Result = result;
        Error = error;
    }

    /// <summary>Whether the condition matched. Always false when none was configured.</summary>
    public bool Blocked { get; }

    /// <summary>The address that was classified, as the selector resolved it.</summary>
    public string? Ip { get; }

    /// <summary>The answer. Null when the lookup failed.</summary>
    public Result? Result { get; }

    /// <summary>Why the lookup failed. Null when it succeeded.</summary>
    public VpnDetectionException? Error { get; }

    /// <summary>
    /// True when <c>AllowBots</c> is on, the address is public and the request's <c>User-Agent</c>
    /// named a crawler, but the lookup went without it: the address was already past
    /// <see cref="CrawlerAgents.MaxAgentsPerAddress"/> crawler agents this hour, or the crawler's name
    /// came after the 1,024 bytes an agent is cut to.
    /// </summary>
    /// <remarks>
    /// Check it before reading a missing <c>Result.UserAgent</c> as your plan serving no verdict,
    /// since here none was asked for. It is set whether or not the lookup succeeded.
    /// </remarks>
    public bool AgentWithheld { get; init; }
}
