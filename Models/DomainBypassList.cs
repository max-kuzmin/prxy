namespace Prxy.Models;

public sealed class DomainBypassList
{
    private readonly bool _matchAll;
    private readonly HashSet<string> _exactHosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _wildcardSuffixes = new();
    private readonly string _displayValue;

    public DomainBypassList(IEnumerable<string> rawPatterns)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var display = new List<string>();

        foreach (var raw in rawPatterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var parts = raw.Split(',');
            for (var i = 0; i < parts.Length; i++)
            {
                var entry = parts[i].Trim().ToLowerInvariant();
                if (entry.Length == 0)
                    continue;

                var schemeIndex = entry.IndexOf("://", StringComparison.Ordinal);
                if (schemeIndex >= 0)
                    entry = entry[(schemeIndex + 3)..];

                var pathIndex = entry.IndexOf('/');
                if (pathIndex >= 0)
                    entry = entry[..pathIndex];

                entry = entry.Trim();
                if (entry.Length == 0)
                    continue;

                if (entry == "*")
                {
                    _matchAll = true;
                    if (seen.Add("*"))
                        display.Add("*");
                    continue;
                }

                if (entry.StartsWith("*.", StringComparison.Ordinal))
                {
                    var domain = NormalizeHost(entry[2..]);
                    if (domain.Length == 0)
                        continue;

                    var suffix = $".{domain}";
                    if (seen.Add($"*{suffix}"))
                    {
                        _wildcardSuffixes.Add(suffix);
                        display.Add($"*{suffix}");
                    }
                    continue;
                }

                if (entry.StartsWith('.'))
                {
                    var domain = NormalizeHost(entry[1..]);
                    if (domain.Length == 0)
                        continue;

                    var suffix = $".{domain}";
                    if (seen.Add(suffix))
                    {
                        _wildcardSuffixes.Add(suffix);
                        display.Add(suffix);
                    }
                    continue;
                }

                var host = NormalizeHost(entry);
                if (host.Length == 0)
                    continue;

                if (seen.Add(host))
                {
                    _exactHosts.Add(host);
                    display.Add(host);
                }
            }
        }

        _displayValue = display.Count == 0 ? "none" : string.Join(",", display);
    }

    public bool IsEmpty => !_matchAll && _exactHosts.Count == 0 && _wildcardSuffixes.Count == 0;

    public string DisplayValue => _displayValue;

    public bool Matches(string host)
    {
        if (IsEmpty || string.IsNullOrWhiteSpace(host))
            return false;

        if (_matchAll)
            return true;

        var normalized = NormalizeHost(host);
        if (normalized.Length == 0)
            return false;

        if (_exactHosts.Contains(normalized))
            return true;

        for (var i = 0; i < _wildcardSuffixes.Count; i++)
        {
            var suffix = _wildcardSuffixes[i];
            if (normalized.Length > suffix.Length && normalized.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static string NormalizeHost(string host)
    {
        var value = host.Trim();
        if (value.StartsWith('[') && value.EndsWith(']') && value.Length > 2)
            value = value[1..^1];

        return value.TrimEnd('.');
    }
}
