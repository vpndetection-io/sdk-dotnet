namespace VPNDetection;

// A member the API serves on some plans alone keeps the type it had while every plan carried it, so
// a decoded answer without it reads that type's empty value. This says which ones it did not carry,
// for the middleware, which treats a member the wire left out as a plan gap and never as that value.
// An answer built in code lists none: it carries what it holds.
internal interface IHeldAbsent
{
    HashSet<string>? NotServed { get; set; }
}

public partial class Asn : IHeldAbsent
{
    private HashSet<string>? notServed;

    HashSet<string>? IHeldAbsent.NotServed
    {
        get => notServed;
        set => notServed = value;
    }
}

// `is_vpn` is a free key's answer's, within its organization's full answers for the day; past them
// the answer is the basics, with `trial_expired` true, and `IsVpn` reads false because the type is
// a plain `bool`, never because the address was checked.
public partial class LookupResponse : IHeldAbsent
{
    private HashSet<string>? notServed;

    HashSet<string>? IHeldAbsent.NotServed
    {
        get => notServed;
        set => notServed = value;
    }
}
