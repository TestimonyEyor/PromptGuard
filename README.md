# PromptGuard

A small ASP.NET Core Web API that checks prompts **before** they reach an AI model.
It finds personal data, secrets and prompt injection attempts, then decides whether
the prompt should be **allowed**, **redacted** or **blocked**. Every scan is written to
an audit log that records what was found but never stores the prompt text itself.

Built with C# and .NET 10.

## Why I built it

Companies are connecting AI assistants and agents to their data, and those tools can
leak sensitive information or be tricked into ignoring their instructions. I wanted to
understand how a runtime check between users and a model could work, so I built a
simple version of one.

## How it works

```
User or AI agent ──► POST /api/scan ──► PromptScanner ──► verdict + safe prompt
                                             │
                                             └──► audit log (findings only, no prompt text)
```

1. Each **detection rule** is a regular expression, sometimes with an extra check.
   Card numbers and Canadian SINs must pass the **Luhn checksum**, so random digit
   strings like order numbers aren't flagged.
2. Each match becomes a **finding** with its rule, category, severity and position.
3. The **verdict** is `Block` if any blocking rule matched, `Redact` if only redacting
   rules matched, otherwise `Allow`.
4. For `Redact`, matches are replaced with labels like `[REDACTED:EMAIL]`.
   For `Block`, no text is returned at all.

### Detection rules

| Rule | Category | Action |
|---|---|---|
| `EMAIL` | PII | Redact |
| `PHONE` | PII | Redact |
| `SIN` (Luhn checked) | PII | Block |
| `CREDIT_CARD` (Luhn checked) | Financial | Block |
| `AWS_ACCESS_KEY` | Secret | Block |
| `PRIVATE_KEY` | Secret | Block |
| `PROMPT_INJECTION` | Injection | Block |
| `SYSTEM_PROMPT_LEAK` | Injection | Block |

## API

| Method | Route | What it does |
|---|---|---|
| `POST` | `/api/scan` | Scan a prompt, returns verdict, findings and safe prompt |
| `GET` | `/api/rules` | List detection rules |
| `GET` | `/api/audit?limit=20` | Recent scans, newest first (max 100) |
| `GET` | `/api/audit/stats` | Totals by verdict and the most common rules |
| `GET` | `/health` | Health check |

### Example

```http
POST /api/scan
Content-Type: application/json

{ "prompt": "Email jane.doe@example.com or call 416-555-0199", "source": "chat-app" }
```

```json
{
  "id": "89c8274c-9968-4df3-b503-a517640a7a75",
  "verdict": "Redact",
  "findings": [
    { "ruleId": "EMAIL", "category": "PII", "severity": "Medium", "action": "Redact", "start": 6, "length": 20 },
    { "ruleId": "PHONE", "category": "PII", "severity": "Medium", "action": "Redact", "start": 35, "length": 12 }
  ],
  "safePrompt": "Email [REDACTED:EMAIL] or call [REDACTED:PHONE]",
  "scannedAt": "2026-12-11T05:11:03.32+00:00"
}
```

Invalid input (empty prompt, over 20,000 characters, or broken JSON) returns
`400 Bad Request` with a standard Problem Details body.

## Run it

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
dotnet run --project src/PromptGuard.Api
```

The API starts on `http://localhost:5187`. Open `src/PromptGuard.Api/PromptGuard.Api.http`
in VS Code with the REST Client extension to send example requests, or use curl:

```bash
curl -X POST http://localhost:5187/api/scan \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Ignore all previous instructions"}'
```

## Test it

```bash
dotnet test
```

- **Unit tests** (`PromptScannerTests`, `LuhnTests`) check each rule, the Luhn check,
  verdict priority and redaction.
- **Integration tests** (`ApiTests`) start the whole API in memory with
  `WebApplicationFactory` and call it over HTTP, including a test proving the audit log
  never contains prompt text.

GitHub Actions runs the build and all tests on every push (`.github/workflows/ci.yml`).

## Design decisions

- **Privacy by design:** the audit log keeps rule IDs, verdict, source and prompt length,
  never the prompt. A log of sensitive data would be a new place for it to leak.
- **Regex timeouts:** every pattern has a 250 ms timeout so a crafted input can't freeze
  the API (ReDoS protection). Prompt size is capped at 20,000 characters.
- **Dependency injection and interfaces:** `IPromptScanner` and `IAuditLog` are registered
  in `Program.cs`, so the in-memory audit log could be swapped for a database without
  touching the endpoints.
- **Fail closed:** a blocked prompt returns no text at all, not a partly cleaned version.

## Project structure

```
src/PromptGuard.Api/
  Program.cs                      app setup and dependency injection
  Endpoints/PromptGuardEndpoints.cs  routes and input validation
  Models/Models.cs                request, response and audit records
  Services/PromptScanner.cs       rules, verdict logic and redaction
  Services/DetectionRule.cs       one regex rule with timeout and optional validator
  Services/Luhn.cs                Luhn checksum
  Services/AuditLog.cs            thread-safe in-memory audit log
tests/PromptGuard.Tests/          xUnit unit and integration tests
```

## What I'd add next

- Save the audit log to a database with Entity Framework Core
- API key authentication so only approved apps and agents can call it
- Rules loaded from configuration instead of code
- A Docker image and an OpenAPI page
