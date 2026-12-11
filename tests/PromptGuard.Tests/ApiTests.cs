using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;

namespace PromptGuard.Tests;

/// <summary>
/// Integration tests: start the whole API in memory and call it over HTTP.
/// </summary>
public class ApiTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Health_returns_ok()
    {
        var response = await _client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Scan_returns_verdict_as_text()
    {
        var response = await _client.PostAsJsonAsync("/api/scan", new { prompt = "call me at 416-555-0199" });
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("\"verdict\":\"Redact\"", body);
        Assert.Contains("[REDACTED:PHONE]", body);
    }

    [Theory]
    [InlineData("{\"prompt\":\"\"}")]
    [InlineData("{}")]
    [InlineData("not json")]
    public async Task Bad_input_returns_400(string json)
    {
        var content = new StringContent(json, Encoding.UTF8, "application/json");

        var response = await _client.PostAsync("/api/scan", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Prompt_over_the_size_limit_returns_400()
    {
        var response = await _client.PostAsJsonAsync("/api/scan", new { prompt = new string('a', 20_001) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Audit_log_never_stores_the_prompt_text()
    {
        const string secretEmail = "audit.check@example.com";
        await _client.PostAsJsonAsync("/api/scan", new { prompt = $"contact {secretEmail}", source = "test" });

        var audit = await _client.GetStringAsync("/api/audit?limit=100");

        Assert.Contains("EMAIL", audit);
        Assert.DoesNotContain(secretEmail, audit);
    }

    [Fact]
    public async Task Rules_endpoint_lists_all_rules()
    {
        var rules = await _client.GetFromJsonAsync<List<Dictionary<string, object>>>("/api/rules");

        Assert.NotNull(rules);
        Assert.Equal(8, rules.Count);
    }
}
