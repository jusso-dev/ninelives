using System.Text.Json;
using System.Text.RegularExpressions;

namespace NineLives.Core.Models;

/// <summary>A request that cannot be meant as it is. The message is for the caller, and names what is wrong.</summary>
public sealed partial class InvalidRequestException(string message, Exception? innerException = null, int statusCode = 400) : Exception(message, innerException)
{
    private const int MaxName = 100;

    public int StatusCode { get; } = statusCode;

    /// <summary>The framework names the types of the program, which tell the caller nothing.</summary>
    public static InvalidRequestException From(JsonException exception)
    {
        var field = exception.Path is { Length: > 2 } path && path.StartsWith("$.", StringComparison.Ordinal) ? path[2..] : null;
        var unknown = UnknownProperty().Match(exception.Message);
        return new InvalidRequestException(
            unknown.Success ? $"There is no field '{(unknown.Groups[1].Length > MaxName ? unknown.Groups[1].Value[..MaxName] : unknown.Groups[1].Value)}'. Check its spelling, because a field that is ignored can protect something."
            // The reader found the mistake, and not whoever wanted to use the value
            : exception.InnerException is JsonException ? $"The JSON is not valid at line {(exception.LineNumber ?? 0) + 1}, character {(exception.BytePositionInLine ?? 0) + 1}."
            : field is null ? "The body must be a JSON object."
            : $"The field '{field}' does not accept this value.",
            exception);
    }

    [GeneratedRegex("^The JSON property '([^']+)' could not be mapped")]
    private static partial Regex UnknownProperty();
}
