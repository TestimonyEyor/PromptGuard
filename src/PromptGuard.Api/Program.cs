using System.Text.Json.Serialization;
using PromptGuard.Api.Endpoints;
using PromptGuard.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// Show enums as readable strings ("Block") instead of numbers (2) in JSON.
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services.AddProblemDetails();

// Bad input (like invalid JSON) should get a clean 400 response, not a crash.
builder.Services.Configure<RouteHandlerOptions>(options => options.ThrowOnBadRequest = false);

// Dependency injection: register each service once and let ASP.NET Core
// hand it to any endpoint that asks for it.
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IPromptScanner, PromptScanner>();
builder.Services.AddSingleton<IAuditLog, InMemoryAuditLog>();

var app = builder.Build();

app.UseExceptionHandler();
app.UseStatusCodePages();

app.MapPromptGuardEndpoints();

app.Run();

// Lets the integration tests start the app in memory with WebApplicationFactory.
public partial class Program;
