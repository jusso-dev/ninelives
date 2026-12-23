using System.Text.Json;
using Microsoft.AspNetCore.Http;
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
                    : "The request body or parameters could not be read.";
                break;

            case UpstreamServiceException:
                statusCode = StatusCodes.Status502BadGateway;
                error = "UpstreamUnavailable";
                message = exception.Message;
                SecurityLogMessages.UpstreamDependencyFailed(_logger, exception, context.Request.Method, path, correlationId);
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
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.ContentLength = null;

        var body = JsonSerializer.SerializeToUtf8Bytes(
            new ErrorResponse(error, message, correlationId),
            NineLivesJsonContext.Default.ErrorResponse);
        await context.Response.Body.WriteAsync(body, CancellationToken.None);
    }
}
