using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using Umbraco.Cms.Core;
using Umbraco.Cms.Core.Models;
using Umbraco.Cms.Core.Services;
using Umbraco.Cms.Core.Services.OperationStatus;
using Umbraco.Cms.Infrastructure.Manifest;

namespace IdentityServer.Sso.Tests;

/// <summary>Sites run one at a time, because Umbraco keeps static state.</summary>
[CollectionDefinition(nameof(SiteCollection), DisableParallelization = true)]
public sealed class SiteCollection;

/// <summary>
/// One site that signs in through its own embedded identity server, with another application registered as a client
/// and accounts listed in the <c>Accounts</c> section.
/// </summary>
public sealed class EmbeddedServerSite : IAsyncLifetime
{
    public const string ClientId = "test-client";
    public const string ClientSecret = "Local-test-only-client-secret-91";
    public const string RedirectUri = "https://client.example/callback";
    public const string SiteClientId = "sso-site";

    private TestSite? site;

    internal TestSite Site => site ?? throw new InvalidOperationException("The site has not started.");

    public async ValueTask InitializeAsync() => site = await TestSite.StartAsync(new Dictionary<string, string?>
    {
        ["IdentityServer:Enabled"] = "true",
        ["IdentityServer:Name"] = "Domain",
        ["IdentityServer:ClientId"] = SiteClientId,
        ["EmbeddedIdentityServer:Clients:0:ClientId"] = ClientId,
        ["EmbeddedIdentityServer:Clients:0:ClientSecret"] = ClientSecret,
        ["EmbeddedIdentityServer:Clients:0:RedirectUris:0"] = RedirectUri,
        ["Accounts:EnsureMemberGroups:0"] = "Sso Members",
        ["Accounts:EnsureUserGroups:0"] = "Sso Editors",
        ["Accounts:EnsureMembers:0:Email"] = "seeded.member@example.test",
        ["Accounts:EnsureMembers:0:MemberGroups:0"] = "Sso Members",
        ["Accounts:EnsureBackOfficeUsers:0:Email"] = "seeded.user@example.test",
        ["Accounts:EnsureBackOfficeUsers:0:Name"] = "Seeded User",
        ["Accounts:EnsureBackOfficeUsers:0:UserGroups:0"] = "ssoEditors",
    }, TestContext.Current.CancellationToken);

    public async ValueTask DisposeAsync()
    {
        if (site is not null) await site.DisposeAsync();
    }
}

[Collection(nameof(SiteCollection))]
public sealed partial class EmbeddedServerSiteTests(EmbeddedServerSite fixture) : IClassFixture<EmbeddedServerSite>
{
    private const string Domain = "Umbraco.Domain";
    private const string DomainMembers = "UmbracoMembers.Domain";

    private TestSite Site => fixture.Site;

    [Theory]
    [InlineData(false, "Sso Members")]
    [InlineData(true, "Sso Editors")]
    public async Task Directory_managed_sign_in_requires_a_matching_group_and_applies_revocations(bool backOffice, string group)
    {
        using var scope = Site.Services.CreateScope();
        var services = scope.ServiceProvider;
        var scheme = backOffice ? Domain : DomainMembers;
        var user = backOffice ? "editor-ticket" : "member-ticket";
        var email = user + "@example.test";
        var account = Account(backOffice ? "S-1-5-21-100-200-300-944" : "S-1-5-21-100-200-300-945", "DOMAIN\\" + user, email);
        Task<string?> SignInAsync(params string[] groups)
            => ReceiveTicketAsync(services, scheme, (account with { Groups = groups }).ToClaims());
        bool Exists() => backOffice ? services.GetRequiredService<IUserService>().GetByEmail(email) is not null
                                    : services.GetRequiredService<IMemberService>().GetByEmail(email) is not null;
        IEnumerable<string> GroupsHeld()
        {
            if (backOffice)
                return services.GetRequiredService<IUserService>().GetByEmail(email)!.Groups.Select(held => held.Name ?? "");
            var members = services.GetRequiredService<IMemberService>();
            return members.GetAllRoles(members.GetByEmail(email)!.Id);
        }

        await WithAccountPolicyAsync(settings =>
        {
            if (backOffice) settings.BackOfficeUsersManagedBy = AccountSource.ActiveDirectory;
            else settings.MembersManagedBy = AccountSource.ActiveDirectory;
        }, async () =>
        {
            Assert.Contains("is not in any directory group", await SignInAsync());
            Assert.False(Exists());
            Assert.Null(await SignInAsync(group));
            Assert.True(Exists());
            Assert.Equal([group], GroupsHeld());
            // The directory has taken the group away. The refusal must be the policy's, not a failed update, and the
            // membership must be gone: a refusal alone would also follow from groups that could not be saved.
            Assert.Contains("is not in any directory group", await SignInAsync());
            Assert.Empty(GroupsHeld());
        });
    }

    [Fact]
    public async Task Both_audiences_get_an_OpenID_Connect_provider_that_reads_metadata_in_process()
    {
        var schemes = Site.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        foreach (var (scheme, audience) in new[] { (Domain, "backoffice"), (DomainMembers, "member") })
        {
            var registered = await schemes.GetSchemeAsync(scheme);
            Assert.NotNull(registered);
            Assert.Equal(typeof(IdentityServerLoginHandler), registered.HandlerType);
            Assert.Equal("Domain", registered.DisplayName);
            var options = Site.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(scheme);
            Assert.Equal(EmbeddedServerSite.SiteClientId, options.ClientId);
            Assert.Null(options.Authority);
            Assert.IsType<EmbeddedIdentityServerConfigurationManager>(options.ConfigurationManager);
            Assert.IsType<EmbeddedIdentityServerBackchannelHandler>(options.BackchannelHttpHandler);
            Assert.Equal("/signin-oidc/" + audience, options.CallbackPath.Value);
            Assert.Equal(OpenIdConnectResponseType.Code, options.ResponseType);
            Assert.Equal(OpenIdConnectResponseMode.Query, options.ResponseMode);
            Assert.Equal(SameSiteMode.Lax, options.CorrelationCookie.SameSite);
            Assert.Equal(SameSiteMode.Lax, options.NonceCookie.SameSite);
            // Lax cookies that follow the request's scheme work over plain HTTP and stay Secure over HTTPS.
            Assert.Equal(CookieSecurePolicy.SameAsRequest, options.CorrelationCookie.SecurePolicy);
            Assert.Equal(CookieSecurePolicy.SameAsRequest, options.NonceCookie.SecurePolicy);
            Assert.False(options.SaveTokens);
            Assert.Equal(["email", "openid", "profile", "roles"], options.Scope.Order(StringComparer.Ordinal));
        }

        // The login screen learns about the backoffice provider from a manifest built from the settings. Kestrel can
        // always negotiate, so the Auto flow redirects to it.
        var reader = Site.Services.GetServices<IPackageManifestReader>().OfType<SsoPackageManifestReader>().Single();
        var extension = Assert.Single(Assert.Single(await reader.ReadPackageManifestsAsync()).Extensions!.Cast<JsonElement>());
        Assert.Equal(Domain, extension.GetProperty("forProviderName").GetString());
        Assert.True(extension.GetProperty("meta").GetProperty("behavior").GetProperty("autoRedirect").GetBoolean());
    }

    [Fact]
    public async Task The_discovery_document_follows_the_request_address()
    {
        using var client = Site.CreateClient();
        var discovery = await GetJsonAsync(client, "/.well-known/openid-configuration");
        Assert.Equal(Site.Origin + "/connect/authorize", discovery.GetProperty("authorization_endpoint").GetString());
        Assert.Equal(Site.Origin + "/connect/token", discovery.GetProperty("token_endpoint").GetString());

        // The site's own handler reads the same metadata from the server in this process, for the current request.
        var manager = Site.Services.GetRequiredService<EmbeddedIdentityServerConfigurationManager>();
        var accessor = Site.Services.GetRequiredService<IHttpContextAccessor>();
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("sso.example");
        context.Request.PathBase = "/wing";
        accessor.HttpContext = context;
        try
        {
            var configuration = await manager.GetConfigurationAsync(TestContext.Current.CancellationToken);
            Assert.Equal("https://sso.example/wing/connect/authorize", configuration.AuthorizationEndpoint);
            Assert.Equal("https://sso.example/wing/connect/token", configuration.TokenEndpoint);
            Assert.NotEmpty(configuration.SigningKeys);
        }
        finally
        {
            accessor.HttpContext = null;
        }
    }

    [Fact]
    public async Task The_server_accepts_only_registered_clients_with_exact_callbacks_and_PKCE()
    {
        using var client = Site.CreateClient();
        foreach (var invalid in new[]
        {
            AuthorizationUrl("not-registered", EmbeddedServerSite.RedirectUri),
            AuthorizationUrl(EmbeddedServerSite.ClientId, "https://other.example/callback"),
            AuthorizationUrl(EmbeddedServerSite.SiteClientId, "https://other.example/signin-oidc/backoffice"),
            AuthorizationUrl(EmbeddedServerSite.SiteClientId, Site.Origin + "/some-other-callback"),
        })
        {
            using var response = await client.GetAsync(QueryHelpers.AddQueryString(invalid, SsoLoginUrls.LocalParameter, "1"), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
        }

        // The site's own client needs no registration. Without Windows credentials it is answered through its callback.
        var ownCallback = Site.Origin + "/signin-oidc/backoffice";
        using (var own = await client.GetAsync(QueryHelpers.AddQueryString(
            AuthorizationUrl(EmbeddedServerSite.SiteClientId, ownCallback), SsoLoginUrls.LocalParameter, "1"), TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.Redirect, own.StatusCode);
            Assert.StartsWith(ownCallback + "?", own.Headers.Location!.ToString());
            Assert.Equal("access_denied", QueryHelpers.ParseQuery(own.Headers.Location.Query)["error"].ToString());
        }

        // A registered client without Windows credentials is invited to negotiate.
        using (var challenge = await client.GetAsync(AuthorizationUrl(EmbeddedServerSite.ClientId, EmbeddedServerSite.RedirectUri), TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, challenge.StatusCode);
            Assert.Contains(challenge.Headers.WwwAuthenticate, header => header.Scheme == "Negotiate");
        }

        var withoutPkce = QueryHelpers.ParseQuery(new Uri(Site.Address, AuthorizationUrl(EmbeddedServerSite.ClientId, EmbeddedServerSite.RedirectUri)).Query)
            .Where(parameter => !parameter.Key.StartsWith("code_challenge", StringComparison.Ordinal))
            .ToDictionary(parameter => parameter.Key, parameter => (string?)parameter.Value.ToString());
        using var missingPkce = await client.GetAsync("/connect/authorize" + QueryString.Create(withoutPkce), TestContext.Current.CancellationToken);
        var error = missingPkce.Headers.Location?.Query ?? await missingPkce.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("invalid_request", error);
    }

    [Fact]
    public async Task The_page_that_invites_Windows_sign_in_carries_the_request_on_to_local_sign_in_unchanged()
    {
        // The page repeats the whole request in its markup, so a value written to break out of an attribute must not.
        const string state = "\"><script>alert(1)</script>&next=<x>";
        using var client = Site.CreateClient();
        using var challenge = await client.GetAsync(
            AuthorizationUrl(EmbeddedServerSite.ClientId, EmbeddedServerSite.RedirectUri, state: state), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, challenge.StatusCode);
        Assert.Equal("no-store", challenge.Headers.CacheControl?.ToString());
        var body = await challenge.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain("<script", body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&amp;" + SsoLoginUrls.LocalParameter + "=1", body);

        // The link a person follows when the browser sends no Windows credentials is the same request, marked so that
        // the server answers the client instead of inviting Windows sign-in again.
        var link = Regex.Match(body, "<a href=\"([^\"]*)\"");
        Assert.True(link.Success, body);
        var target = new Uri(Site.Address, WebUtility.HtmlDecode(link.Groups[1].Value));
        Assert.Equal("/connect/authorize", target.AbsolutePath);
        var query = QueryHelpers.ParseQuery(target.Query);
        Assert.Equal(new[] { "1" }, query[SsoLoginUrls.LocalParameter].ToArray());
        Assert.Equal(state, query["state"].ToString());
        Assert.Equal(EmbeddedServerSite.ClientId, query["client_id"].ToString());
        Assert.Equal(EmbeddedServerSite.RedirectUri, query["redirect_uri"].ToString());
        Assert.Equal("S256", query["code_challenge_method"].ToString());
        Assert.NotEmpty(query["code_challenge"].ToString());
    }

    [Theory]
    [InlineData("backoffice", "/umbraco/logout")]
    [InlineData("member", "/")]
    public async Task A_callback_the_identity_server_did_not_complete_returns_to_sign_in_with_a_reason_and_no_detail(string audience, string page)
    {
        using var client = Site.CreateClient();
        using var response = await client.GetAsync(
            $"/signin-oidc/{audience}?error=access_denied&error_description=internal-detail&state=not-a-state-this-site-issued",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = new Uri(Site.Address, response.Headers.Location!);
        Assert.Equal(page, location.AbsolutePath);
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("The identity server did not complete the sign-in.", query[SsoRefusal.DeniedParameter].ToString());
        Assert.DoesNotContain("internal-detail", location.Query);
        // A member returns to the password form, so the page does not start single sign-on again.
        Assert.Equal(audience == "member", query.ContainsKey(SsoLoginUrls.LocalParameter));
    }

    [Fact]
    public async Task A_client_record_left_by_a_former_release_is_refused_at_Umbracos_own_authorize_endpoint()
    {
        // Former releases kept the embedded server's clients in Umbraco's own store, where Umbraco's endpoints would
        // still serve them. Both records here are complete enough for Umbraco to serve; only the first has the
        // display name those releases gave their clients.
        const string refusal = "may only use the /connect/authorize endpoint";
        using var scope = Site.Services.CreateScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        ValueTask<object> RegisterAsync(string clientId, string displayName)
        {
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                DisplayName = displayName,
                ClientType = OpenIddictConstants.ClientTypes.Public,
            };
            descriptor.RedirectUris.Add(new Uri(EmbeddedServerSite.RedirectUri));
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.ResponseTypes.Code);
            return applications.CreateAsync(descriptor, TestContext.Current.CancellationToken);
        }

        var former = await RegisterAsync("former-release-client", EmbeddedIdentityServerDefaults.ClientDisplayNamePrefix + "former-release-client");
        var other = await RegisterAsync("other-store-client", "Another application");
        try
        {
            using var client = Site.CreateClient();
            async Task<string> AuthorizeAsync(string clientId)
            {
                using var response = await client.GetAsync("/umbraco/management/api/v1/security/back-office/authorize" + QueryString.Create(new Dictionary<string, string?>
                {
                    ["client_id"] = clientId,
                    ["redirect_uri"] = EmbeddedServerSite.RedirectUri,
                    ["response_type"] = "code",
                    ["state"] = "state-1",
                    ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(RandomNumberGenerator.GetBytes(32))),
                    ["code_challenge_method"] = "S256",
                }), TestContext.Current.CancellationToken);
                var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
                // The refusal reaches the client in its redirect address or in the page, depending on the server's settings.
                return $"{(int)response.StatusCode} {WebUtility.UrlDecode(response.Headers.Location?.ToString())} {body}";
            }

            Assert.Contains(refusal, await AuthorizeAsync("former-release-client"));
            Assert.DoesNotContain(refusal, await AuthorizeAsync("other-store-client"));
        }
        finally
        {
            await applications.DeleteAsync(former, TestContext.Current.CancellationToken);
            await applications.DeleteAsync(other, TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task A_registered_client_gets_tokens_for_the_current_Windows_user_once()
    {
        // Negotiate falls back to NTLM on the loopback address, so the current Windows account signs in without
        // Kerberos; other platforms have no current Windows account.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Signing in needs Windows authentication for the account running the tests.");
        using var windows = new HttpClient(new HttpClientHandler { UseDefaultCredentials = true, AllowAutoRedirect = false })
        {
            BaseAddress = Site.Address, Timeout = TimeSpan.FromSeconds(60),
        };
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        using var authorize = await windows.GetAsync(AuthorizationUrl(EmbeddedServerSite.ClientId, EmbeddedServerSite.RedirectUri, verifier), TestContext.Current.CancellationToken);
        var body = await authorize.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(authorize.StatusCode == HttpStatusCode.Redirect, $"Authorize answered {(int)authorize.StatusCode}: {body}");
        var code = QueryHelpers.ParseQuery(authorize.Headers.Location!.Query)["code"].ToString();
        Assert.NotEmpty(code);

        using var client = Site.CreateClient();
        var exchange = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = EmbeddedServerSite.RedirectUri,
            ["client_id"] = EmbeddedServerSite.ClientId, ["client_secret"] = EmbeddedServerSite.ClientSecret, ["code_verifier"] = verifier,
        };
        async Task<string?> RefusedAsync(Action<Dictionary<string, string>> change)
        {
            var changed = new Dictionary<string, string>(exchange);
            change(changed);
            using var refused = await client.PostAsync("/connect/token", new FormUrlEncodedContent(changed), TestContext.Current.CancellationToken);
            var answer = await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.False(refused.IsSuccessStatusCode, answer);
            return JsonDocument.Parse(answer).RootElement.GetProperty("error").GetString();
        }

        // A client registered with a secret gets nothing without it, or with another one.
        Assert.Equal("invalid_client", await RefusedAsync(request => request.Remove("client_secret")));
        Assert.Equal("invalid_client", await RefusedAsync(request => request["client_secret"] = EmbeddedServerSite.ClientSecret + "-almost"));
        // The site's own client has no secret, and a code issued to another client is not its to redeem.
        Assert.Equal("invalid_grant", await RefusedAsync(request =>
        {
            request["client_id"] = EmbeddedServerSite.SiteClientId;
            request.Remove("client_secret");
        }));

        // None of the refused attempts used the code up: the client it was issued to still redeems it.
        using var token = await client.PostAsync("/connect/token", new FormUrlEncodedContent(exchange), TestContext.Current.CancellationToken);
        var json = await token.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(token.IsSuccessStatusCode, json);
        var idToken = new JsonWebToken(JsonDocument.Parse(json).RootElement.GetProperty("id_token").GetString());
#pragma warning disable CA1416 // Skipped above on other platforms.
        Assert.Equal(WindowsIdentity.GetCurrent().User!.Value, idToken.Subject);
#pragma warning restore CA1416

        // The server exchanges a code once, so it refuses the same request the second time.
        using var replay = await client.PostAsync("/connect/token", new FormUrlEncodedContent(exchange), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        var refusal = await replay.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", JsonDocument.Parse(refusal).RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task The_back_channel_answers_in_process_for_the_embedded_endpoints_only()
    {
        // RFC 2606 reserves .invalid so DNS resolution always fails, and port 65530 has no listener:
        // any attempt to open an outbound HTTP socket to this address would throw HttpRequestException.
        const string unreachable = "https://unreachable-sso-host.invalid:65530";
        var backchannel = Site.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(DomainMembers).Backchannel;
        async Task<string?> RedeemAsync(string tokenEndpoint)
        {
            using var response = await backchannel.PostAsync(tokenEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = EmbeddedServerSite.SiteClientId,
                ["code"] = "non-existent-code",
                ["redirect_uri"] = unreachable + "/signin-oidc/member",
                ["code_verifier"] = "a-test-verifier-with-at-least-forty-three-characters-1234567",
            }), TestContext.Current.CancellationToken);
            var payload = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{tokenEndpoint} answered {(int)response.StatusCode}: {payload}");
            return JsonDocument.Parse(payload).RootElement.GetProperty("error").GetString();
        }

        // The token endpoint of the unreachable host is answered in memory by EmbeddedIdentityServerHost, also where
        // the site is mounted under a path of its own.
        Assert.Equal("invalid_grant", await RedeemAsync(unreachable + "/connect/token"));
        Assert.Equal("invalid_grant", await RedeemAsync(unreachable + "/wing/connect/token"));

        // Any other address is not the identity server's. It is reported missing here, and nothing is fetched.
        using (var other = await backchannel.GetAsync(unreachable + "/umbraco/management/api/v1/server/status", TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);

        // The sign-in callback redeems its code in the middle of a request, which must still be the current request
        // when the exchange returns.
        var accessor = Site.Services.GetRequiredService<IHttpContextAccessor>();
        var callback = new DefaultHttpContext { RequestServices = Site.Services };
        callback.Request.PathBase = "/mounted";
        accessor.HttpContext = callback;
        try
        {
            Assert.Equal("invalid_grant", await RedeemAsync(unreachable + "/mounted/connect/token"));
            Assert.Same(callback, accessor.HttpContext);
        }
        finally
        {
            accessor.HttpContext = null;
        }
    }

    [Fact]
    public async Task Sign_in_redeems_its_code_in_process_when_the_address_the_browser_used_is_unreachable()
    {
        // The simulated browser routes its front-channel requests into Kestrel while sending Host: localhost:<closedPort>.
        // Inside the server, OpenIdConnectHandler has no such routing, so redeeming the code at http://localhost:<closedPort>/connect/token
        // would fail with Connection Refused if any outbound TCP socket were opened; it succeeds ONLY in memory.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Signing in needs Windows authentication for the account running the tests.");

        // Allocate and immediately close a local TCP port so nothing listens on localhost:<closedPort>.
        int closedPort;
        using (var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
        }
        string closedHost = $"localhost:{closedPort}";

        using var browserHandler = new SocketsHttpHandler
        {
            UseCookies = true,
            AllowAutoRedirect = false,
            Credentials = CredentialCache.DefaultCredentials,
            ConnectCallback = async (_, ct) =>
            {
                var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
                await socket.ConnectAsync(IPAddress.Loopback, Site.Address.Port, ct);
                return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
            },
        };
        using var browser = new HttpClient(browserHandler)
        {
            BaseAddress = new Uri($"http://{closedHost}"),
            Timeout = TimeSpan.FromSeconds(60),
        };

        using var challengeResp = await browser.GetAsync(
            "/umbraco/surface/MemberLogin/Login?provider=" + DomainMembers + "&returnUrl=%2Fprivate%2F",
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, challengeResp.StatusCode);
        var authorizeLocation = challengeResp.Headers.Location!;
        Assert.Equal($"http://{closedHost}/connect/authorize", authorizeLocation.GetLeftPart(UriPartial.Path));

        using var authorizeResp = await browser.GetAsync(authorizeLocation, TestContext.Current.CancellationToken);
        var authorizeBody = await authorizeResp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(authorizeResp.StatusCode == HttpStatusCode.Redirect,
            $"Authorize answered {(int)authorizeResp.StatusCode}: {authorizeBody}");
        var callbackLocation = authorizeResp.Headers.Location!;
        Assert.Equal($"http://{closedHost}/signin-oidc/member", callbackLocation.GetLeftPart(UriPartial.Path));
        Assert.NotEmpty(QueryHelpers.ParseQuery(callbackLocation.Query)["code"].ToString());

        using var callbackResp = await browser.GetAsync(callbackLocation, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, callbackResp.StatusCode);
        var afterOidc = callbackResp.Headers.Location!.ToString();
        Assert.DoesNotContain(SsoRefusal.DeniedParameter, afterOidc, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_password_form_resumes_authorization_without_the_external_provider()
    {
        const string authorize = "/umbraco/management/api/v1/security/back-office/authorize";
        var original = authorize + "?client_id=umbraco-back-office&state=keep-me&code_challenge=challenge&identity_provider=" + Domain;
        using var client = Site.CreateClient();
        using var response = await client.GetAsync("/umbraco/login?ReturnUrl=" + Uri.EscapeDataString(original), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = new Uri(Site.Address, response.Headers.Location!);
        Assert.Equal("/umbraco/login", location.AbsolutePath);
        var continuation = new Uri(Site.Address, QueryHelpers.ParseQuery(location.Query)["ReturnUrl"].ToString());
        Assert.Equal(authorize, continuation.AbsolutePath);
        var query = QueryHelpers.ParseQuery(continuation.Query);
        Assert.False(query.ContainsKey("identity_provider"));
        Assert.Equal("keep-me", query["state"].ToString());
        Assert.Equal("challenge", query["code_challenge"].ToString());

        // A request without an external provider is the password form's own and is left alone.
        using var plain = await client.GetAsync("/umbraco/login?ReturnUrl=" + Uri.EscapeDataString(authorize + "?state=x"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
    }

    [Fact]
    public async Task A_member_provider_that_is_not_offered_returns_to_the_page_with_the_password_form()
    {
        using var client = Site.CreateClient();
        using var response = await client.GetAsync("/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Unknown&returnUrl="
            + Uri.EscapeDataString("/private/?id=4"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = new Uri(Site.Address, response.Headers.Location!);
        Assert.Equal("/private/", location.AbsolutePath);
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("4", query["id"].ToString());
        Assert.Equal("1", query[SsoLoginUrls.LocalParameter].ToString());
        Assert.Equal("That sign-in provider is not available.", query[SsoRefusal.DeniedParameter].ToString());
    }

    [Fact]
    public async Task The_configured_groups_and_accounts_exist_once_the_site_runs()
    {
        await WaitUntilAsync(() => Site.Services.GetRequiredService<IUserService>().GetByEmail("seeded.user@example.test") is not null,
            "the configured backoffice user");
        var users = Site.Services.GetRequiredService<IUserService>();
        var user = users.GetByEmail("seeded.user@example.test")!;
        Assert.Equal("Seeded User", user.Name);
        Assert.Equal("seeded.user@example.test", user.Username);
        // The alias comes from the name; the seed may name it in any case.
        Assert.Contains(user.Groups, group => string.Equals(group.Alias, "ssoEditors", StringComparison.OrdinalIgnoreCase));

        var members = Site.Services.GetRequiredService<IMemberService>();
        var member = members.GetByEmail("seeded.member@example.test");
        Assert.NotNull(member);
        Assert.Equal(["Sso Members"], members.GetAllRoles(member.Id));
        Assert.NotNull(await Site.Services.GetRequiredService<IMemberGroupService>().GetByNameAsync("Sso Members"));
    }

    [Fact]
    public async Task A_pre_created_user_is_locked_to_the_first_Windows_identity_and_retired_on_delete()
    {
        const string first = "S-1-5-21-100-200-300-1001";
        const string other = "S-1-5-21-100-200-300-2002";
        var user = await Site.CreateUserAsync("test.user", "test.user@example.invalid", "Test User");

        // The first sign-in matches the pre-created username regardless of case and links the SID.
        Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(first, "DOMAIN\\TEST.USER"), Domain)));
        // A new person given the same username and email is someone else.
        var refused = await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(other, "DOMAIN\\Test.User", "test.user@example.invalid"), Domain));
        Assert.False(refused.Allowed);
        Assert.Equal("unauthorized", refused.Status);

        // Deleting the user who is linked keeps the row with its name and frees the username and email.
        var userService = Assert.IsType<RetiringUserService>(Site.Services.GetRequiredService<IUserService>());
        var stamp = (await userService.GetAsync(user.Key))!.SecurityStamp;
        Assert.Equal(UserOperationStatus.Success, await userService.DeleteAsync(Constants.Security.SuperUserKey, user.Key));
        var retired = (await userService.GetAsync(user.Key))!;
        Assert.Equal(first, retired.Username);
        Assert.Equal($"{first}@{AccountRetirement.RetiredEmailDomain}", retired.Email);
        Assert.False(retired.IsApproved);
        Assert.Equal("Test User", retired.Name);
        Assert.Null(userService.GetByUsername("test.user"));
        Assert.Null(userService.GetByEmail("test.user@example.invalid"));
        // A new security stamp ends the sessions the person still has.
        Assert.False(string.IsNullOrEmpty(retired.SecurityStamp));
        Assert.NotEqual(stamp, retired.SecurityStamp);
        // The link stays, so that Umbraco finds the disabled account instead of making a new one for the identity.
        Assert.Equal([first], Site.Services.GetRequiredService<IExternalLoginWithKeyService>().GetExternalLogins(user.Key).Select(login => login.ProviderKey));
        Assert.Equal(ProvisioningResult.Unauthorized("This account has been retired."),
            await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(first, "DOMAIN\\Test.User"), Domain)));

        // The directory gives the name to a new person: an administrator creates the account again, and it is theirs.
        var successor = await Site.CreateUserAsync("test.user", "test.user@example.invalid", "Test User");
        Assert.NotEqual(user.Key, successor.Key);
        Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(other, "DOMAIN\\Test.User"), Domain)));
        Assert.Equal([other], Site.Services.GetRequiredService<IExternalLoginWithKeyService>().GetExternalLogins(successor.Key).Select(login => login.ProviderKey));

        // A user who never signed in is deleted as Umbraco deletes it.
        var unused = await Site.CreateUserAsync("never.used", "never.used@example.invalid", "Never Used");
        Assert.Equal(UserOperationStatus.Success, await userService.DeleteAsync(Constants.Security.SuperUserKey, unused.Key));
        Assert.Null(await userService.GetAsync(unused.Key));
    }

    [Fact]
    public async Task A_member_linked_to_a_Windows_identity_is_retired_on_delete()
    {
        const string sid = "S-1-5-21-500-600-700-3003";
        var member = Site.CreateMember("member.user", "member.user@example.invalid", "Member User");
        Assert.True((await Site.ProvisionAsync(p => p.ProvisionMemberAsync(Account(sid, "DOMAIN\\Member.User"), DomainMembers))).Allowed);

        using (var scope = Site.Services.CreateScope())
        {
            var editing = scope.ServiceProvider.GetRequiredService<IMemberEditingService>();
            Assert.IsType<RetiringMemberEditingService>(editing);
            Assert.True((await editing.DeleteAsync(member.Key, Constants.Security.SuperUserKey)).Success);
        }

        var members = Site.Services.GetRequiredService<IMemberService>();
        var retired = members.GetById(member.Key);
        Assert.NotNull(retired);
        Assert.Equal(sid, retired.Username);
        Assert.Equal($"{sid}@{AccountRetirement.RetiredEmailDomain}", retired.Email);
        Assert.False(retired.IsApproved);
        Assert.Equal("Member User", retired.Name);
        // The old username and address are free for whoever the directory gives them to next.
        Assert.Null(members.GetByUsername("member.user"));
        Assert.Null(members.GetByEmail("member.user@example.invalid"));
        Assert.Equal([sid], Site.Services.GetRequiredService<IExternalLoginWithKeyService>().GetExternalLogins(member.Key).Select(login => login.ProviderKey));
        Assert.Equal(ProvisioningResult.Unauthorized("This account has been retired."),
            await Site.ProvisionAsync(p => p.ProvisionMemberAsync(Account(sid, "DOMAIN\\Member.User"), DomainMembers)));

        // A member created again under the old name belongs to whoever signs in to it first.
        var successor = Site.CreateMember("member.user", "member.user@example.invalid", "Member User");
        Assert.NotEqual(member.Key, successor.Key);
        Assert.True((await Site.ProvisionAsync(p => p.ProvisionMemberAsync(Account("S-1-5-21-500-600-700-4004", "DOMAIN\\Member.User"), DomainMembers))).Allowed);
    }

    /// <summary>
    /// Hands a provider's callback a validated ticket, as the OpenID Connect handler does once the identity server has
    /// answered, and returns the refusal the person is sent back with, or null when the sign-in goes on to Umbraco.
    /// <paramref name="linkingUserId"/> is the id of the signed-in user who is linking the provider from their profile,
    /// when that is what the sign-in is for.
    /// </summary>
    private static async Task<string?> ReceiveTicketAsync(IServiceProvider services, string scheme, IEnumerable<Claim> claims, string? linkingUserId = null)
    {
        var registered = (await services.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(scheme))!;
        var options = services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(scheme);
        var properties = new AuthenticationProperties();
        // ASP.NET Core Identity marks a link started for a signed-in user with that user's id under this name.
        if (linkingUserId is not null) properties.Items["XsrfId"] = linkingUserId;
        var http = new DefaultHttpContext { RequestServices = services };
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(claims, scheme)), properties, scheme);
        var received = new TicketReceivedContext(http, registered, options, ticket);
        await options.Events.TicketReceived(received);
        if (received.Result?.Handled != true) return null;

        Assert.Equal(StatusCodes.Status302Found, http.Response.StatusCode);
        var location = new Uri(new Uri("https://site.example"), http.Response.Headers.Location.ToString());
        return QueryHelpers.ParseQuery(location.Query)[SsoRefusal.DeniedParameter].ToString();
    }

    /// <summary>
    /// Runs <paramref name="test"/> with the site's account policy changed, and puts the policy back whatever happens.
    /// The policy is one object for the whole site, which the tests of this class share and run one at a time.
    /// </summary>
    private async Task WithAccountPolicyAsync(Action<AccountsSettings> change, Func<Task> test)
    {
        var settings = Site.Services.GetRequiredService<IOptions<AccountsSettings>>().Value;
        var original = (settings.BackOfficeUsersManagedBy, settings.MembersManagedBy, settings.ActiveDirectoryGroupPattern, settings.LinkByUserNameOnFirstSignIn);
        change(settings);
        try
        {
            await test();
        }
        finally
        {
            (settings.BackOfficeUsersManagedBy, settings.MembersManagedBy, settings.ActiveDirectoryGroupPattern, settings.LinkByUserNameOnFirstSignIn) = original;
        }
    }

    /// <summary>Stores a Windows identity as an account's external login, as the directory picker does when an administrator creates the account.</summary>
    private async Task LinkAsync(Guid accountKey, string sid, params string[] schemes)
    {
        using var scope = Site.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<AccountProvisioning>().LinkAsync(accountKey, sid, schemes);
    }

    /// <summary>A sign-in as a provider presents it, with a domain account name such as <c>DOMAIN\Test.User</c>.</summary>
    private static SsoAccount Account(string sid, string accountName, string? email = null)
    {
        var userName = accountName[(accountName.IndexOf('\\') + 1)..];
        return new SsoAccount(sid, accountName, userName, userName.Replace('.', ' '), email, null, null, true, []);
    }

    private static string AuthorizationUrl(string clientId, string redirectUri, string? verifier = null, string state = "state-1")
        => "/connect/authorize" + QueryString.Create(new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["response_type"] = "code",
            ["scope"] = "openid",
            ["state"] = state,
            ["nonce"] = "nonce-1",
            ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier ?? Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32))))),
            ["code_challenge_method"] = "S256",
        });

    private static async Task<JsonElement> GetJsonAsync(HttpClient client, string path)
    {
        using var response = await client.GetAsync(path);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"{path} answered {(int)response.StatusCode}: {body}");
        return JsonDocument.Parse(body).RootElement.Clone();
    }

    /// <summary>Polls for up to 15 seconds, for work the started notification does in the background.</summary>
    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        for (var attempt = 0; attempt < 150; attempt++)
        {
            if (condition()) return;
            await Task.Delay(100);
        }
        Assert.Fail($"Waited 15 seconds for {what}.");
    }
}
