using System.Globalization;
using Microsoft.AspNetCore.Http.Metadata;
using NineLives.Core.Models;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Names of parameters that an endpoint reads by itself. Without names, it accepts any.</summary>
internal sealed record KnownParameters(params string[] Names)
{
    /// <summary>
    /// Refuses a parameter that the endpoint does not know, or whose value it cannot use. A filter with a misspelt name would
    /// otherwise select everything, and nothing in the answer would say so.
    /// </summary>
    public static Task CheckAsync(HttpContext http, RequestDelegate next)
    {
        if (http.Request.Query.Count > 0 && http.Request.Path.StartsWithSegments("/api/v1", StringComparison.OrdinalIgnoreCase) && http.GetPrincipal() is not null &&
            http.GetEndpoint() is { } endpoint && endpoint.Metadata.GetMetadata<KnownParameters>() is var own && own is not { Names.Length: 0 })
        {
            var parameters = endpoint.Metadata.GetOrderedMetadata<IParameterBindingMetadata>().Where(p => p.HasTryParse || p.ParameterInfo.ParameterType == typeof(string)).ToList();
            var known = parameters.Select(p => p.Name).Concat(own?.Names ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (http.Request.Query.Keys.FirstOrDefault(name => !known.Contains(name)) is { } unknown)
            {
                throw new InvalidRequestException($"There is no parameter '{(unknown.Length > 100 ? unknown[..100] : unknown)}' at this address. {(known.Count == 0 ? "It has none." : $"It has {string.Join(", ", known.Order(StringComparer.Ordinal))}.")}");
            }

            if (parameters.Find(p => http.Request.Query[p.Name].ToString() is { Length: > 0 } value && !Accepts(p.ParameterInfo.ParameterType, value)) is { } wrong)
            {
                throw new InvalidRequestException($"The parameter '{wrong.Name}' does not accept this value.");
            }
        }

        return next(http);
    }

    private static bool Accepts(Type type, string value) =>
        type == typeof(int?) || type == typeof(int) ? int.TryParse(value, CultureInfo.InvariantCulture, out _)
        : type == typeof(long?) || type == typeof(long) ? long.TryParse(value, CultureInfo.InvariantCulture, out _)
        : type != typeof(bool?) && type != typeof(bool) || bool.TryParse(value, out _);
}
