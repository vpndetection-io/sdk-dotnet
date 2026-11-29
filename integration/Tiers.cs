using Xunit;

namespace VPNDetection.Integration;

/// <summary>
/// Which plan tiers a run can observe, and the secret each one needs.
/// </summary>
/// <remarks>
/// A tier is observable only when its secret holds something NON-EMPTY. CI interpolates a secret
/// that does not exist to an empty string rather than leaving the variable unset, and a client
/// built with an empty key sends no authorization header at all, so an empty secret would quietly
/// run as a second unauthenticated rung and make every comparison against it vacuously true.
/// </remarks>
internal sealed record Rung(string Tier, string? Secret, bool Widens)
{
    /// <summary>
    /// Ascending, one rung per plan tier. <see cref="Widens"/> is what a rung promises against
    /// whichever observable rung sits below it: the first paid tier serves strictly more than no
    /// key; every paid plan answers the same fields, so a higher paid tier only keeps what the one
    /// under it serves. The free rung's key is on the free plan: its answer has every field while its
    /// organization's full answers for the UTC day last, and the basics, with no <c>is_vpn</c>, after,
    /// so it promises nothing and is never the rung a later one is compared against.
    /// </summary>
    /// <remarks>
    /// Field COUNTS are deliberately absent. Pinning "starter answers seven fields" turns a pricing
    /// change into a red SDK build; the relation between the tiers is what the client has to keep.
    /// </remarks>
    internal static readonly IReadOnlyList<Rung> All = new[]
    {
        new Rung("unauth", null, false),
        new Rung("free", "VPNDETECTION_STAGING_KEY_FREE", false),
        new Rung("starter", "VPNDETECTION_STAGING_KEY_STARTER", true),
        new Rung("scale", "VPNDETECTION_STAGING_KEY_SCALE", false),
        new Rung("max", "VPNDETECTION_STAGING_KEY_MAX", false),
    };

    internal static Rung Unauth => All[0];

    /// <summary>A key on the free plan, answered in full for its organization's first lookups each UTC day.</summary>
    internal static Rung Free => All[1];

    /// <summary>The cheapest rung a batch can run on: POST /batch needs a paid plan.</summary>
    internal static Rung Paid => All[2];

    internal static Rung Max => All[^1];

    /// <summary>The tiers this run can exercise, in plan order.</summary>
    internal static IReadOnlyList<Rung> Observable
        => All.Where(rung => rung.SkipReason is null).ToArray();

    internal string Key
        => Secret is null
            ? string.Empty
            : (Environment.GetEnvironmentVariable(Secret) ?? string.Empty).Trim();

    /// <summary>Why this rung cannot be exercised, or null when it can.</summary>
    internal string? SkipReason
        => Secret is null || Key.Length > 0
            ? null
            : $"{Secret} is not set, so the {Tier} tier cannot be exercised";

    /// <summary>Skips the calling test, naming the secret, rather than failing for want of one.</summary>
    internal void SkipUnlessKeyed() => Assert.SkipWhen(SkipReason is not null, SkipReason ?? string.Empty);

    /// <summary>
    /// The ladder needs two rungs to say anything. The unauthenticated one is always there, so this
    /// only fires when no tier secret at all is configured.
    /// </summary>
    internal static void SkipUnlessLadder()
        => Assert.SkipWhen(Observable.Count < 2, "no tier secret is set, so there is no ladder to compare");
}
