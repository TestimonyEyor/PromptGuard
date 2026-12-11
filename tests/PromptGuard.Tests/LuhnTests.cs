using PromptGuard.Api.Services;

namespace PromptGuard.Tests;

public class LuhnTests
{
    [Theory]
    [InlineData("4111111111111111")]
    [InlineData("4111 1111 1111 1111")]
    [InlineData("046 454 286")]
    [InlineData("79927398713")]
    public void Valid_numbers_pass(string value) => Assert.True(Luhn.IsValid(value));

    [Theory]
    [InlineData("4111111111111112")]
    [InlineData("1234567890123456")]
    [InlineData("7")]
    [InlineData("")]
    public void Invalid_numbers_fail(string value) => Assert.False(Luhn.IsValid(value));
}
