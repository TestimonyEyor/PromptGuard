using System.Collections.Concurrent;
using PromptGuard.Api.Models;

namespace PromptGuard.Api.Services;

public interface IAuditLog
{
    void Record(ScanResult result, string? source, int promptLength);
    IReadOnlyList<AuditEntry> GetRecent(int limit);
    AuditStats GetStats();
}

/// <summary>
/// Keeps the most recent scans in memory. Thread safe, because ASP.NET Core
/// handles many requests at the same time. Swapping this for a database later
/// only means writing another class that implements IAuditLog.
/// </summary>
public sealed class InMemoryAuditLog : IAuditLog
{
    public const int Capacity = 1000;

    private readonly ConcurrentQueue<AuditEntry> _entries = new();

    public void Record(ScanResult result, string? source, int promptLength)
    {
        var ruleIds = result.Findings.Select(f => f.RuleId).Distinct().ToList();
        _entries.Enqueue(new AuditEntry(result.Id, result.ScannedAt, source, result.Verdict, promptLength, ruleIds));

        // Drop the oldest entries so memory use stays bounded.
        while (_entries.Count > Capacity && _entries.TryDequeue(out _))
        {
        }
    }

    public IReadOnlyList<AuditEntry> GetRecent(int limit) =>
        _entries.Reverse().Take(limit).ToList();

    public AuditStats GetStats()
    {
        var snapshot = _entries.ToArray();

        var topRules = snapshot
            .SelectMany(e => e.RuleIds)
            .GroupBy(id => id)
            .OrderByDescending(g => g.Count())
            .Take(5)
            .ToDictionary(g => g.Key, g => g.Count());

        return new AuditStats(
            TotalScans: snapshot.Length,
            Allowed: snapshot.Count(e => e.Verdict == Verdict.Allow),
            Redacted: snapshot.Count(e => e.Verdict == Verdict.Redact),
            Blocked: snapshot.Count(e => e.Verdict == Verdict.Block),
            TopRules: topRules);
    }
}
