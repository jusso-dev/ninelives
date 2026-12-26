using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Logging;

namespace NineLives.Security.Middleware;

/// <summary>
/// Converts unhandled exceptions into the standard <see cref="ErrorResponse"/> body with a correlation ID,
/// without exposing internal exception details to the caller.
/// </summary>
public sealed class ExceptionHandlingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<ExceptionHandlingMiddleware> _logger;

    public ExceptionHandlingMiddleware(RequestDelegate next, ILogger<ExceptionHandlingMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
            if (context.Response is { StatusCode: >= 400, HasStarted: false, ContentType: null, ContentLength: null } && context.Request.Path.StartsWithSegments("/api"))
            {
                await WriteMissingBodyAsync(context);
            }
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // The client has gone; there is nobody to answer.
        }
        catch (Exception ex) when (!context.Response.HasStarted)
        {
            await WriteErrorAsync(context, ex);
        }
    }

    /// <summary>For the other middleware, which has no endpoint that could answer.</summary>
    internal static Task RefuseAsync(HttpContext context, int status, string error, string message)
    {
        context.Response.StatusCode = status;
        return WriteBodyAsync(context, new ErrorResponse(error, message, context.TraceIdentifier));
    }

    /// <summary>The framework answers with a number alone when a parameter, a path or a method is wrong.</summary>
    private static Task WriteMissingBodyAsync(HttpContext context)
    {
        var (error, message) = context.Response.StatusCode switch
        {
            StatusCodes.Status400BadRequest => ("InvalidRequest", "The request body or parameters could not be read."),
            StatusCodes.Status404NotFound => ("NotFound", "There is nothing at this address."),
            StatusCodes.Status405MethodNotAllowed => ("MethodNotAllowed", $"This address does not support {(HttpMethods.IsGet(context.Request.Method) ? "GET" : "this method")}."),
            StatusCodes.Status415UnsupportedMediaType => ("UnsupportedMediaType", "Send the body as application/json."),
            _ => ("RequestFailed", "The request could not be answered.")
        };
        return WriteBodyAsync(context, new ErrorResponse(error, message, context.TraceIdentifier));
    }

    private static async Task WriteBodyAsync(HttpContext context, ErrorResponse error)
    {
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.ContentLength = null;
        await context.Response.Body.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(error, NineLivesJsonContext.Default.ErrorResponse), CancellationToken.None);
    }

    private async Task WriteErrorAsync(HttpContext context, Exception exception)
    {
        var correlationId = context.TraceIdentifier;
        var path = Redactor.Sanitize(context.Request.Path.Value);

        int statusCode;
        string error;
        string message;

        switch (exception)
        {
            case BadHttpRequestException badRequest:
                statusCode = badRequest.StatusCode;
                error = "InvalidRequest";
                message = statusCode == StatusCodes.Status413PayloadTooLarge
                    ? "Request body is too large."
                    : badRequest.InnerException is JsonException json ? InvalidRequestException.From(json).Message
                    : context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == false ? "The request has no body."
                    : "The request body or parameters could not be read.";
                break;

            case InvalidRequestException invalid:
                statusCode = invalid.StatusCode;
                error = "InvalidRequest";
                message = exception.Message;
                break;

            case UpstreamServiceException:
                statusCode = StatusCodes.Status502BadGateway;
                error = "UpstreamUnavailable";
                message = exception.Message;
                SecurityLogMessages.UpstreamDependencyFailed(_logger, exception, context.Request.Method, path, correlationId);
                break;

            case StorageUnavailableException:
                statusCode = StatusCodes.Status503ServiceUnavailable;
                error = "StorageUnavailable";
                message = exception.Message;
                SecurityLogMessages.UnhandledRequestException(_logger, exception, context.Request.Method, path, correlationId);
                break;

            default:
                statusCode = StatusCodes.Status500InternalServerError;
                error = "InternalError";
                message = "An unexpected error occurred. Quote the correlation ID when reporting this.";
                SecurityLogMessages.UnhandledRequestException(_logger, exception, context.Request.Method, path, correlationId);
                break;
        }

        // Keep the headers already set by SecurityHeadersMiddleware; only replace the body.
        context.Response.StatusCode = statusCode;
        await WriteBodyAsync(context, new ErrorResponse(error, message, correlationId));
    }
}
