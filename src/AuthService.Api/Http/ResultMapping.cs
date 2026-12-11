using AuthService.Application.Common;

namespace AuthService.Api.Http;

/// <summary>Maps application results to HTTP responses. Errors become RFC 7807 ProblemDetails.</summary>
public static class ResultMapping
{
    public static IResult ToProblem(this Error error)
    {
        if (error.Details is not null)
        {
            return TypedResults.ValidationProblem(
                error.Details.ToDictionary(k => k.Key, v => v.Value),
                detail: error.Message,
                title: "One or more validation errors occurred.",
                extensions: new Dictionary<string, object?> { ["code"] = error.Code });
        }

        var status = StatusCode(error.Type);
        return TypedResults.Problem(
            title: Title(status),
            detail: error.Message,
            statusCode: status,
            extensions: new Dictionary<string, object?> { ["code"] = error.Code });
    }

    public static IResult ToHttp<T>(this Result<T> result, Func<T, IResult>? onSuccess = null) =>
        result.IsSuccess ? (onSuccess?.Invoke(result.Value) ?? TypedResults.Ok(result.Value)) : result.Error!.ToProblem();

    public static IResult ToHttp(this Result result) =>
        result.IsSuccess ? TypedResults.NoContent() : result.Error!.ToProblem();

    /// <summary>OAuth endpoints must answer with {"error": "...", "error_description": "..."} (RFC 6749 section 5.2).</summary>
    public static IResult ToOAuthError(this Error error)
    {
        var status = error.Code == "invalid_client" ? StatusCodes.Status401Unauthorized : StatusCodes.Status400BadRequest;
        return TypedResults.Json(new OAuthErrorResponse(error.Code, error.Message), statusCode: status);
    }

    public static int StatusCode(ErrorType type) => type switch
    {
        ErrorType.Validation => StatusCodes.Status400BadRequest,
        ErrorType.Unauthorized => StatusCodes.Status401Unauthorized,
        ErrorType.Forbidden => StatusCodes.Status403Forbidden,
        ErrorType.NotFound => StatusCodes.Status404NotFound,
        ErrorType.Conflict => StatusCodes.Status409Conflict,
        _ => StatusCodes.Status500InternalServerError,
    };

    private static string Title(int status) => status switch
    {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
}

public sealed record OAuthErrorResponse(
    [property: System.Text.Json.Serialization.JsonPropertyName("error")] string Error,
    [property: System.Text.Json.Serialization.JsonPropertyName("error_description")] string ErrorDescription);
