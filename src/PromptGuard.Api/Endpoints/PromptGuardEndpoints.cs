using PromptGuard.Api.Models;
using PromptGuard.Api.Services;

namespace PromptGuard.Api.Endpoints;

public static class PromptGuardEndpoints
{
    public const int MaxPromptLength = 20_000;

    public static IEndpointRouteBuilder MapPromptGuardEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

        var api = app.MapGroup("/api");

        // Scan a prompt and get back a verdict plus a safe copy of the text.
        api.MapPost("/scan", (ScanRequest request, IPromptScanner scanner, IAuditLog audit) =>
        {
            var errors = Validate(request);
            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            var result = scanner.Scan(request.Prompt!);
            audit.Record(result, request.Source, request.Prompt!.Length);
            return Results.Ok(result);
        });

        // List the detection rules the scanner uses.
        api.MapGet("/rules", (IPromptScanner scanner) => Results.Ok(scanner.Rules));

        // Most recent scans, newest first. Never includes prompt text.
        api.MapGet("/audit", (IAuditLog audit, int? limit) =>
        {
            var take = Math.Clamp(limit ?? 20, 1, 100);
            return Results.Ok(audit.GetRecent(take));
        });

        // Totals by verdict and the rules that fire most often.
        api.MapGet("/audit/stats", (IAuditLog audit) => Results.Ok(audit.GetStats()));

        return app;
    }

    private static Dictionary<string, string[]> Validate(ScanRequest request)
    {
        var errors = new Dictionary<string, string[]>();

        if (string.IsNullOrWhiteSpace(request.Prompt))
        {
            errors["prompt"] = ["Prompt is required."];
        }
        else if (request.Prompt.Length > MaxPromptLength)
        {
            errors["prompt"] = [$"Prompt must be {MaxPromptLength:N0} characters or fewer."];
        }

        if (request.Source is { Length: > 100 })
        {
            errors["source"] = ["Source must be 100 characters or fewer."];
        }

        return errors;
    }
}
