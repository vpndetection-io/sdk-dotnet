using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace VPNDetection.Middleware;

/// <summary>
/// Deciding whether an answer is worth blocking.
/// </summary>
/// <remarks>
/// <para>A condition is written in the shape of a served answer and keyed by the same names the
/// API uses, so what you write here reads like what you get back:</para>
/// <code>
/// new Condition { ["is_tor"] = true }
/// new Condition { ["is_vpn"] = true, ["vpn"] = new Condition { ["provider"] = "nordvpn" } }
/// new Condition { ["dcproxy"] = new Condition { ["hits"] = Bound.Gte(5) } }
/// new Condition { ["asn"] = new Condition { ["type"] = new[] { "hosting", "business" } } }
/// </code>
/// <para>A rule on residential proxies or hosting also refuses people on iCloud Private Relay, Apple's
/// service for iPhone and Mac users, whose addresses are often seen as both. To act on either, decide
/// in your own code and check <c>IsRelay</c> first:</para>
/// <code>
/// if (lookup.Result?.IsRelay != true &amp;&amp; lookup.Result?.IsHosting == true)
/// {
///     // your own step: a challenge, a second look, a refusal
/// }
/// </code>
/// <para>A value may be a scalar (equality, strings without regard to case), a collection meaning
/// any-of, a <see cref="Bound"/> comparing a number, or a nested condition. A term on a member the
/// answer holds as a list matches when any one element matches it: <c>["pubproxy"] = new
/// Condition { ["protocols"] = "socks5" }</c>, or <c>["web"] = new Condition { ["port"] = 443 }</c>,
/// which must hold on a single row. A condition checks positive signals, so <c>false</c> and
/// <c>null</c> are ignored, even among the alternatives in a list.</para>
/// </remarks>
public sealed class Condition : Dictionary<string, object?>
{
    /// <summary>An empty condition. Refused by <see cref="Validate"/>, as every empty one is.</summary>
    public Condition()
    {
    }

    /// <summary>Whether an answer satisfies any of the conditions, and should be blocked.</summary>
    public static bool Matches(IReadOnlyList<Condition> conditions, Result result)
    {
        Dictionary<string, object?> served = Served.Of(result);
        return conditions.Any(one => MatchesObject(one, served));
    }

    /// <summary>
    /// The members a condition names that this answer did not carry: a top-level member, or one
    /// inside an object the answer holds, by its path (<c>location.city</c>).
    /// </summary>
    /// <remarks>
    /// <para>A field your plan does not include is absent rather than false, so a condition naming
    /// one can never match and the block would silently never fire. An empty object is a real
    /// answer, meaning the flag above it is false, so nothing inside one is reported: <c>vpn</c>
    /// present but empty is not a plan gap. A populated object carries every member the plan
    /// includes, so a member missing there is one, such as the AS's <c>type</c> or the VPN's
    /// <c>confidence</c> on an answer the wire left it out of. A number, a string or a flag holds no
    /// members, so a nested condition inside one can never match, and each of its terms is reported
    /// by its path too.</para>
    /// <para>A bogon's answer reports nothing missing: it is synthesized in the widest shape, so
    /// every member is present but a user agent's verdict, which a locally answered bogon never
    /// carries and no plan gap explains.</para>
    /// </remarks>
    public static IReadOnlyList<string> MissingMembers(
        IReadOnlyList<Condition> conditions, Result result)
    {
        if (result.IsBogon)
        {
            return [];
        }
        Dictionary<string, object?> served = Served.Of(result);
        var missing = new List<string>();
        foreach (Condition one in conditions)
        {
            CollectMissing(one, served, string.Empty, missing);
        }
        return missing;
    }

    /// <summary>
    /// Refuses an empty list, a condition that constrains nothing or a bound written as a plain map.
    /// Leave the list unset to let everyone through.
    /// </summary>
    /// <remarks>
    /// <para>Ignoring <c>false</c> means <c>["is_vpn"] = false</c> and an empty condition have no
    /// terms left to satisfy, so they would match every answer and block all traffic. Nobody writes
    /// that on purpose, and failing when the middleware is built beats discovering it in
    /// production.</para>
    /// <para>A map such as <c>{ "gte": 5 }</c> under a member reads as a nested condition on a
    /// member named <c>gte</c>, which no answer holds, so it never matches: write it as
    /// <c>Bound.Gte(5)</c>. The refusal names the member's path.</para>
    /// </remarks>
    public static void Validate(IReadOnlyList<Condition>? conditions)
    {
        if (conditions is null)
        {
            return;
        }
        if (conditions.Count == 0)
        {
            throw new ArgumentException(
                "vpndetection: an empty list constrains nothing. Leave BlockCondition unset to let everyone through.");
        }
        foreach (Condition one in conditions)
        {
            if (ConstraintCount(one) == 0)
            {
                throw new ArgumentException(
                    "vpndetection: block condition constrains nothing, which would block every "
                    + "request; a member set to false or null is ignored, so state the positive "
                    + "signals you act on");
            }
            RefusePlainMapBounds(one, string.Empty);
        }
    }

    private static void RefusePlainMapBounds(object? condition, string path)
    {
        switch (condition)
        {
            case IDictionary map:
                // The condition itself is at no path, and its keys are members rather than a bound.
                if (path.Length > 0 && IsPlainBound(map))
                {
                    throw new ArgumentException(
                        $"vpndetection: block condition {path} has a bound written as a plain map, which "
                        + "no answer can match; build it with Bound, as in Bound.Gte(5)");
                }
                foreach (DictionaryEntry entry in map)
                {
                    RefusePlainMapBounds(entry.Value, path.Length == 0 ? $"{entry.Key}" : $"{path}.{entry.Key}");
                }
                break;
            case string:
                break;
            case IEnumerable anyOf:
                foreach (object? entry in anyOf)
                {
                    RefusePlainMapBounds(entry, path);
                }
                break;
        }
    }

    // A map of nothing but bound operators names no member any answer holds.
    private static bool IsPlainBound(IDictionary map)
        => map.Count > 0 && map.Keys.Cast<object>().All(key => key is "gte" or "gt" or "lte" or "lt");

    /// <summary>How many leaf constraints a condition actually carries.</summary>
    public static int ConstraintCount(object? condition) => condition switch
    {
        null => 0,
        false => 0,
        Bound => 1,
        IDictionary map => map.Values.Cast<object?>().Sum(ConstraintCount),
        string => 1,
        IEnumerable list => list.Cast<object?>().Sum(ConstraintCount),
        _ => 1,
    };

    private static void CollectMissing(
        IDictionary condition, IDictionary served, string prefix, List<string> missing)
    {
        foreach (DictionaryEntry entry in condition)
        {
            if (ConstraintCount(entry.Value) == 0)
            {
                continue;
            }
            string key = (string)entry.Key;
            string path = prefix + key;
            if (!served.Contains(key))
            {
                if (!missing.Contains(path))
                {
                    missing.Add(path);
                }
                continue;
            }
            if (entry.Value is not IDictionary nested)
            {
                continue;
            }
            object? got = Unwrap(served[key]);
            // A served list is never missing, and an object served empty is a real answer.
            if (got is IList or IDictionary { Count: 0 })
            {
                continue;
            }
            // A number, a string or a flag holds no members, so every term inside one is missing.
            CollectMissing(nested, got as IDictionary ?? new Dictionary<string, object?>(), path + ".", missing);
        }
    }

    private static bool MatchesObject(IDictionary condition, object? value)
    {
        if (value is not IDictionary served)
        {
            return false;
        }
        foreach (DictionaryEntry entry in condition)
        {
            if (ConstraintCount(entry.Value) == 0)
            {
                continue;
            }
            string key = (string)entry.Key;
            object? got = served.Contains(key) ? served[key] : null;
            if (!MatchesValue(entry.Value, got))
            {
                return false;
            }
        }
        return true;
    }

    // An ABSENT member arrives here as null, which is exactly what "not in your plan" looks like.
    // Every branch below must therefore reject it, which is what makes an unserved member fail a
    // match rather than pass it.
    private static bool MatchesValue(object? want, object? got)
    {
        got = Unwrap(got);
        // A member the answer holds as a list (pubproxy's protocols, the web rows, bittorrent's
        // clients, bot's agents and categories) matches when any one element does. An object term
        // is therefore a partial match on a single element, never spread across several.
        if (got is IList elements)
        {
            return elements.Cast<object?>().Any(element => MatchesValue(want, element));
        }
        switch (want)
        {
            case Bound bound:
                return bound.Matches(got);
            case string text:
                // Providers are lowercase slugs on the wire and a caller should not have to know
                // that, so a string compares without case.
                return got is string other
                    && string.Equals(text, other, StringComparison.OrdinalIgnoreCase);
            case bool flag:
                return got is bool actual && flag == actual;
            case IDictionary nested:
                return MatchesObject(nested, got);
            case IEnumerable anyOf:
                return anyOf.Cast<object?>()
                    .Any(entry => ConstraintCount(entry) > 0 && MatchesValue(entry, got));
            default:
                if (want is not null && Bound.TryAsDouble(want, out double wanted))
                {
                    return got is not null && Bound.TryAsDouble(got, out double actualNumber)
                        && wanted == actualNumber;
                }
                return Equals(want, got);
        }
    }

    // The detail objects come back as JsonElement, because that is what deserializing an arbitrary
    // shape gives. Comparing against one directly would fail every time.
    private static object? Unwrap(object? value) => value is JsonElement element
        ? element.ValueKind switch
        {
            JsonValueKind.String => element.GetString(),
            JsonValueKind.Number => element.GetDouble(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Null or JsonValueKind.Undefined => null,
            JsonValueKind.Array => element.EnumerateArray().Select(item => (object?)item).ToList(),
            JsonValueKind.Object => element.EnumerateObject()
                .ToDictionary(member => member.Name, member => member.Value),
            _ => value,
        }
        : value;
}
