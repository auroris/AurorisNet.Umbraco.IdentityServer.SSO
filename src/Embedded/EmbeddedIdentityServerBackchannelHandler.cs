using System.Net;
using Microsoft.Extensions.Primitives;

namespace IdentityServer.Sso;

/// <summary>
/// Dispatches OpenID Connect back-channel requests (such as <c>POST .../connect/token</c>) directly
/// to <see cref="EmbeddedIdentityServerHost"/> in memory instead of opening an outbound TCP socket
/// to the address derived from the incoming <c>Host</c> header.
/// </summary>
internal sealed class EmbeddedIdentityServerBackchannelHandler(
    EmbeddedIdentityServerHost server,
    IHttpContextAccessor httpContextAccessor,
    IServiceProvider rootServices) : HttpMessageHandler
{
    private static readonly string[] KnownEndpointSuffixes =
    [
        "/" + EmbeddedIdentityServerDefaults.TokenEndpoint,
        "/" + EmbeddedIdentityServerDefaults.AuthorizationEndpoint,
        "/.well-known/openid-configuration",
        "/.well-known/jwks",
    ];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri
            ?? throw new InvalidOperationException("The embedded identity server back-channel request has no URI.");
        if (!uri.IsAbsoluteUri || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new InvalidOperationException($"Unsupported embedded identity server back-channel URI '{uri}'.");

        var outerContext = httpContextAccessor.HttpContext;
        var innerContext = new DefaultHttpContext
        {
            RequestServices = outerContext?.RequestServices ?? rootServices,
            RequestAborted = cancellationToken,
        };

        innerContext.Connection.RemoteIpAddress = IPAddress.Loopback;
        innerContext.Connection.LocalIpAddress = IPAddress.Loopback;
        innerContext.Request.Method = request.Method.Method;
        innerContext.Request.Scheme = uri.Scheme;
        innerContext.Request.Host = HostString.FromUriComponent(uri);
        var (pathBase, path) = SplitPath(PathString.FromUriComponent(uri), outerContext?.Request.PathBase ?? PathString.Empty);
        innerContext.Request.PathBase = pathBase;
        innerContext.Request.Path = path;
        innerContext.Request.QueryString = QueryString.FromUriComponent(uri);

        if (!EmbeddedIdentityServerDefaults.IsEmbeddedEndpoint(innerContext.Request))
            return new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request };

        foreach (var header in request.Headers)
            innerContext.Request.Headers[header.Key] = new StringValues(header.Value.ToArray());

        if (!innerContext.Request.Headers.ContainsKey("Host"))
            innerContext.Request.Headers.Host = innerContext.Request.Host.Value;

        using var requestBody = new MemoryStream();
        if (request.Content is not null)
        {
            foreach (var header in request.Content.Headers)
                innerContext.Request.Headers[header.Key] = new StringValues(header.Value.ToArray());

            await request.Content.CopyToAsync(requestBody, cancellationToken);
            requestBody.Position = 0;
            innerContext.Request.Body = requestBody;
            innerContext.Request.ContentLength = requestBody.Length;
        }

        using var responseBody = new MemoryStream();
        innerContext.Response.Body = responseBody;

        // The accessor keeps the current context per execution flow, and setting it also clears the context it
        // replaces for every flow that shares that one. Set here, the inner context would take the calling
        // request's context away for the rest of that request, and putting it back from this method never reaches
        // the caller. So the server runs in a flow of its own, which starts without a context and ends without one.
        Task invocation;
        using (ExecutionContext.SuppressFlow())
        {
            invocation = Task.Run(async () =>
            {
                httpContextAccessor.HttpContext = innerContext;
                try
                {
                    await server.InvokeAsync(innerContext);
                }
                finally
                {
                    httpContextAccessor.HttpContext = null;
                }
            });
        }
        await invocation;

        var response = new HttpResponseMessage((HttpStatusCode)innerContext.Response.StatusCode)
        {
            RequestMessage = request,
            Content = new ByteArrayContent(responseBody.ToArray()),
        };
        foreach (var header in innerContext.Response.Headers)
        {
            var values = header.Value.ToArray();
            if (!response.Headers.TryAddWithoutValidation(header.Key, values))
                response.Content.Headers.TryAddWithoutValidation(header.Key, values);
        }

        return response;
    }

    private static (PathString PathBase, PathString Path) SplitPath(PathString fullPath, PathString outerPathBase)
    {
        if (outerPathBase.HasValue
            && fullPath.StartsWithSegments(outerPathBase, StringComparison.OrdinalIgnoreCase, out var remaining)
            && remaining.HasValue)
        {
            return (outerPathBase, remaining);
        }

        var raw = fullPath.Value ?? "";
        foreach (var suffix in KnownEndpointSuffixes)
        {
            if (raw.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                var prefixLength = raw.Length - suffix.Length;
                return prefixLength > 0
                    ? (new PathString(raw[..prefixLength]), new PathString(raw[prefixLength..]))
                    : (PathString.Empty, fullPath);
            }
        }

        return (PathString.Empty, fullPath);
    }
}
