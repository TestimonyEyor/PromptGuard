namespace PromptGuard.Api.Services;

/// <summary>
/// The Luhn checksum, used by credit card numbers and Canadian SINs.
/// Checking it means a random run of digits (like an order number) is not
/// mistaken for a real card number.
/// </summary>
public static class Luhn
{
    public static bool IsValid(string value)
    {
        var digits = value.Where(char.IsDigit).Select(c => c - '0').ToArray();
        if (digits.Length < 2)
        {
            return false;
        }

        var sum = 0;
        var doubleIt = false;

        // Walk from the rightmost digit to the left, doubling every second digit.
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var d = digits[i];
            if (doubleIt)
            {
                d *= 2;
                if (d > 9)
                {
                    d -= 9;
                }
            }

            sum += d;
            doubleIt = !doubleIt;
        }

        return sum % 10 == 0;
    }
}
