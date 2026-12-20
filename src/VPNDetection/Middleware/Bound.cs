namespace VPNDetection.Middleware;

/// <summary>
/// A bound on a numeric member. Every side set must hold, so two of them are a range:
/// <c>Bound.Gte(5).AndLt(100)</c>. A NaN limit is refused with <see cref="System.ArgumentException"/>.
/// </summary>
public sealed class Bound
{
    private readonly double? gte;
    private readonly double? gt;
    private readonly double? lte;
    private readonly double? lt;

    private Bound(double? gte, double? gt, double? lte, double? lt)
    {
        this.gte = gte;
        this.gt = gt;
        this.lte = lte;
        this.lt = lt;
    }

    /// <summary>At or above <paramref name="value"/>.</summary>
    public static Bound Gte(double value) => new(Limit(value, "gte"), null, null, null);

    /// <summary>Strictly above <paramref name="value"/>.</summary>
    public static Bound Gt(double value) => new(null, Limit(value, "gt"), null, null);

    /// <summary>At or below <paramref name="value"/>.</summary>
    public static Bound Lte(double value) => new(null, null, Limit(value, "lte"), null);

    /// <summary>Strictly below <paramref name="value"/>.</summary>
    public static Bound Lt(double value) => new(null, null, null, Limit(value, "lt"));

    /// <summary>Narrows this bound, so <c>Gte(5).AndLt(100)</c> is a range.</summary>
    public Bound AndGte(double value) => new(Limit(value, "gte"), gt, lte, lt);

    /// <summary>Narrows this bound.</summary>
    public Bound AndGt(double value) => new(gte, Limit(value, "gt"), lte, lt);

    /// <summary>Narrows this bound.</summary>
    public Bound AndLte(double value) => new(gte, gt, Limit(value, "lte"), lt);

    /// <summary>Narrows this bound.</summary>
    public Bound AndLt(double value) => new(gte, gt, lte, Limit(value, "lt"));

    // Every comparison with NaN is false, so a NaN lower limit held for every answer carrying
    // the member, blocking all of them, and a NaN upper limit for none.
    private static double Limit(double value, string side)
    {
        if (double.IsNaN(value))
        {
            throw new System.ArgumentException(
                $"vpndetection: a bound's {side} limit is NaN, which no answer can be compared with",
                nameof(value));
        }
        return value;
    }

    internal bool Matches(object? got)
    {
        if (got is null || !TryAsDouble(got, out double value))
        {
            return false;
        }
        if (gte is not null && value < gte)
        {
            return false;
        }
        if (gt is not null && value <= gt)
        {
            return false;
        }
        if (lte is not null && value > lte)
        {
            return false;
        }
        return lt is null || value < lt;
    }

    internal static bool TryAsDouble(object value, out double result)
    {
        switch (value)
        {
            case bool:
                result = 0;
                return false;
            case sbyte or byte or short or ushort or int or uint or long or ulong or float
                or double or decimal:
                result = System.Convert.ToDouble(value);
                return true;
            default:
                result = 0;
                return false;
        }
    }
}
