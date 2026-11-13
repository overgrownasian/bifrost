using System.ComponentModel.DataAnnotations;

namespace Bifrost.Models;

public sealed class GraphSignInQuery : IValidatableObject
{
    [Required, StringLength(254), RegularExpression(@"^[\p{L}\p{N}_.+'#\-]+@[\p{L}\p{N}.\-]+$",
        ErrorMessage = "Enter the full Entra sign-in name, such as name@example.com.")]
    public string Account { get; set; } = "";
    public DateTimeOffset Start { get; set; }
    public DateTimeOffset End { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Start >= End || End - Start > TimeSpan.FromDays(7) ||
            End > DateTimeOffset.UtcNow.AddMinutes(1) || Start < DateTimeOffset.UtcNow.AddDays(-31))
            yield return new("Use an investigation window of up to seven days within the last 31 days.");
    }
}
