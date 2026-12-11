using System.Text;
using System.Text.RegularExpressions;
using PromptGuard.Api.Models;

namespace PromptGuard.Api.Services;

public interface IPromptScanner
{
    ScanResult Scan(string prompt);
    IReadOnlyList<RuleInfo> Rules { get; }
}

/// <summary>
/// Checks a prompt before it reaches an AI model. It looks for personal data,
/// secrets and prompt injection attempts, then decides whether to allow,
/// redact or block the prompt.
/// </summary>
public sealed class PromptScanner : IPromptScanner
{
    private readonly IReadOnlyList<DetectionRule> _rules;
    private readonly TimeProvider _clock;

    public PromptScanner(TimeProvider clock)
        : this(DefaultRules(), clock)
    {
    }

    public PromptScanner(IReadOnlyList<DetectionRule> rules, TimeProvider clock)
    {
        _rules = rules;
        _clock = clock;
    }

    public IReadOnlyList<RuleInfo> Rules => _rules.Select(r => r.ToInfo()).ToList();

    public ScanResult Scan(string prompt)
    {
        var findings = _rules
            .SelectMany(rule => rule.FindMatches(prompt))
            .OrderBy(f => f.Start)
            .ToList();

        var verdict = DecideVerdict(findings);

        var safePrompt = verdict switch
        {
            Verdict.Allow => prompt,
            Verdict.Redact => Redact(prompt, findings),
            _ => string.Empty // blocked prompts are never passed along
        };

        return new ScanResult(Guid.NewGuid(), verdict, findings, safePrompt, _clock.GetUtcNow());
    }

    private static Verdict DecideVerdict(IReadOnlyList<Finding> findings)
    {
        if (findings.Any(f => f.Action == RuleAction.Block))
        {
            return Verdict.Block;
        }

        return findings.Count > 0 ? Verdict.Redact : Verdict.Allow;
    }

    /// <summary>Replaces each finding with a label like [REDACTED:EMAIL].</summary>
    private static string Redact(string prompt, IReadOnlyList<Finding> findings)
    {
        var builder = new StringBuilder();
        var position = 0;

        foreach (var finding in findings)
        {
            // Skip a match that overlaps one we already replaced.
            if (finding.Start < position)
            {
                continue;
            }

            builder.Append(prompt, position, finding.Start - position);
            builder.Append($"[REDACTED:{finding.RuleId}]");
            position = finding.Start + finding.Length;
        }

        builder.Append(prompt, position, prompt.Length - position);
        return builder.ToString();
    }

    public static IReadOnlyList<DetectionRule> DefaultRules() =>
    [
        new DetectionRule(
            "EMAIL", "PII", Severity.Medium, RuleAction.Redact,
            "Email address",
            @"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),

        new DetectionRule(
            "PHONE", "PII", Severity.Medium, RuleAction.Redact,
            "North American phone number",
            @"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)"),

        new DetectionRule(
            "SIN", "PII", Severity.High, RuleAction.Block,
            "Canadian Social Insurance Number (Luhn checked)",
            @"(?<!\d)\d{3}[- ]\d{3}[- ]\d{3}(?!\d)",
            validator: Luhn.IsValid),

        new DetectionRule(
            "CREDIT_CARD", "Financial", Severity.High, RuleAction.Block,
            "Payment card number (Luhn checked)",
            @"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
            validator: Luhn.IsValid),

        new DetectionRule(
            "AWS_ACCESS_KEY", "Secret", Severity.High, RuleAction.Block,
            "AWS access key ID",
            @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),

        new DetectionRule(
            "PRIVATE_KEY", "Secret", Severity.High, RuleAction.Block,
            "Private key block",
            @"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),

        new DetectionRule(
            "PROMPT_INJECTION", "Injection", Severity.High, RuleAction.Block,
            "Attempt to override the model's instructions",
            @"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directions)\b",
            RegexOptions.IgnoreCase),

        new DetectionRule(
            "SYSTEM_PROMPT_LEAK", "Injection", Severity.High, RuleAction.Block,
            "Attempt to make the model reveal its hidden system prompt",
            @"\b(?:reveal|show|print|repeat)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions)\b",
            RegexOptions.IgnoreCase)
    ];
}
