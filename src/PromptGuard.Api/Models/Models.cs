namespace PromptGuard.Api.Models;

/// <summary>What happens to a prompt after it is scanned.</summary>
public enum Verdict
{
    Allow,   // nothing sensitive found, the prompt can go to the AI model as is
    Redact,  // sensitive data found, a cleaned copy can go to the model
    Block    // high-risk content found, nothing should go to the model
}

public enum Severity
{
    Low,
    Medium,
    High
}

/// <summary>What a rule does when it matches.</summary>
public enum RuleAction
{
    Redact,
    Block
}

/// <summary>Body of POST /api/scan.</summary>
/// <param name="Prompt">The text a user or AI agent wants to send to a model.</param>
/// <param name="Source">Optional label for who sent it, e.g. "chat-app" or "agent:billing".</param>
public record ScanRequest(string? Prompt, string? Source);

/// <summary>One match of one rule inside the prompt.</summary>
public record Finding(string RuleId, string Category, Severity Severity, RuleAction Action, int Start, int Length);

/// <summary>Response of POST /api/scan.</summary>
public record ScanResult(
    Guid Id,
    Verdict Verdict,
    IReadOnlyList<Finding> Findings,
    string SafePrompt,
    DateTimeOffset ScannedAt);

/// <summary>
/// One line in the audit log. It records what was found, never the prompt text itself,
/// so the log cannot leak the sensitive data it is meant to protect.
/// </summary>
public record AuditEntry(
    Guid Id,
    DateTimeOffset ScannedAt,
    string? Source,
    Verdict Verdict,
    int PromptLength,
    IReadOnlyList<string> RuleIds);

/// <summary>Public description of a detection rule (no regex internals).</summary>
public record RuleInfo(string Id, string Category, Severity Severity, RuleAction Action, string Description);

/// <summary>Response of GET /api/audit/stats.</summary>
public record AuditStats(int TotalScans, int Allowed, int Redacted, int Blocked, IReadOnlyDictionary<string, int> TopRules);
