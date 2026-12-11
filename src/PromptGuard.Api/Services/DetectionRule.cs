using System.Text.RegularExpressions;
using PromptGuard.Api.Models;

namespace PromptGuard.Api.Services;

/// <summary>
/// A single thing the scanner looks for. Each rule is a regular expression plus an
/// optional extra check (for example the Luhn checksum for card numbers) that cuts
/// down on false positives.
/// </summary>
public sealed class DetectionRule
{
    // Every regex gets a timeout so a huge or malicious prompt can't hang the API
    // (protection against ReDoS, regular expression denial of service).
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private readonly Regex _regex;
    private readonly Func<string, bool>? _validator;

    public DetectionRule(
        string id,
        string category,
        Severity severity,
        RuleAction action,
        string description,
        string pattern,
        RegexOptions options = RegexOptions.None,
        Func<string, bool>? validator = null)
    {
        Id = id;
        Category = category;
        Severity = severity;
        Action = action;
        Description = description;
        _regex = new Regex(pattern, options | RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout);
        _validator = validator;
    }

    public string Id { get; }
    public string Category { get; }
    public Severity Severity { get; }
    public RuleAction Action { get; }
    public string Description { get; }

    public IEnumerable<Finding> FindMatches(string text)
    {
        foreach (Match match in _regex.Matches(text))
        {
            if (_validator is null || _validator(match.Value))
            {
                yield return new Finding(Id, Category, Severity, Action, match.Index, match.Length);
            }
        }
    }

    public RuleInfo ToInfo() => new(Id, Category, Severity, Action, Description);
}
