using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Umbraco.Cms.Core;
using Umbraco.Cms.Core.Services;
using Umbraco.Cms.Core.Services.OperationStatus;
using Umbraco.Cms.Infrastructure.Manifest;
using Umbraco.Cms.Web.Common.Security;

namespace IdentityServer.Sso.Tests;

[Collection(nameof(SiteCollection))]
public sealed class ExternalServerSiteTests
{
    [Fact]
    public async Task An_external_server_for_members_only_registers_one_provider_and_no_embedded_server()
    {
        await using var site = await TestSite.StartAsync(new Dictionary<string, string?>
        {
            ["IdentityServer:Enabled"] = "true",
            ["IdentityServer:Name"] = "Domain",
            // A reserved name that never resolves, so discovery fails at once.
            ["IdentityServer:Authority"] = "https://idp.invalid",
            ["IdentityServer:ClientId"] = "sso-site",
            ["IdentityServer:BackOfficeEnabled"] = "false",
        }, TestContext.Current.CancellationToken);

        var schemes = site.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        Assert.Null(await schemes.GetSchemeAsync("Umbraco.Domain"));
        var member = await schemes.GetSchemeAsync("UmbracoMembers.Domain");
        Assert.NotNull(member);
        Assert.Equal(typeof(IdentityServerLoginHandler), member.HandlerType);
        var options = site.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get("UmbracoMembers.Domain");
        Assert.Equal("https://idp.invalid", options.Authority);
        // Left as configured, the site reads metadata over HTTPS only and checks the server's certificate itself.
        Assert.True(options.RequireHttpsMetadata);
        Assert.Null(options.BackchannelHttpHandler);
        Assert.False(options.SaveTokens);

        // Nothing uses the embedded server, so it is left out and its paths fall through to Umbraco.
        Assert.False(site.Services.GetRequiredService<IOptions<EmbeddedIdentityServerSettings>>().Value.Enabled);
        Assert.Null(site.Services.GetService<EmbeddedIdentityServerHost>());
        using var client = site.CreateClient();
        using (var authorize = await client.GetAsync("/connect/authorize?client_id=anything", TestContext.Current.CancellationToken))
        using (var unknown = await client.GetAsync("/no-such-page/at-all?client_id=anything", TestContext.Current.CancellationToken))
        {
            Assert.NotEqual(HttpStatusCode.BadRequest, authorize.StatusCode);
            Assert.NotEqual(HttpStatusCode.Unauthorized, authorize.StatusCode);
            // Umbraco answers it as it answers any address that is no page of the site.
            Assert.Equal(unknown.StatusCode, authorize.StatusCode);
        }

        // The backoffice login screen has no button to show.
        var reader = site.Services.GetServices<IPackageManifestReader>().OfType<SsoPackageManifestReader>().Single();
        Assert.Empty(await reader.ReadPackageManifestsAsync());

        // An unreachable identity server sends the member back to the page with the password form and the reason.
        using var response = await client.GetAsync("/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Domain&returnUrl="
            + Uri.EscapeDataString("/private/?id=4"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = new Uri(site.Address, response.Headers.Location!);
        Assert.Equal("/private/", location.AbsolutePath);
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("4", query["id"].ToString());
        Assert.Equal("1", query[SsoLoginUrls.LocalParameter].ToString());
        Assert.Contains("unavailable", query[SsoRefusal.DeniedParameter].ToString());
    }

    [Fact]
    public async Task A_login_flow_that_names_a_switched_off_provider_stops_the_site_at_startup()
    {
        var error = await Assert.ThrowsAnyAsync<Exception>(() => TestSite.StartAsync(new Dictionary<string, string?>
        {
            ["IdentityServer:Enabled"] = "false",
            ["BackOfficeLogin:DefaultFlow"] = "IdentityServer",
        }, TestContext.Current.CancellationToken));
        Assert.Contains("BackOfficeLogin selects IdentityServer", error.ToString());
    }

    [Theory]
    [InlineData("DefaultFlow", "2")]
    [InlineData("DebugFlow", "99")]
    public async Task A_login_flow_given_as_a_number_that_names_no_flow_stops_the_site_at_startup(string setting, string value)
    {
        // The configuration binder takes any number for a flow, 2 included, which was the removed Windows flow. Only the
        // package's own check stands between such a value and a login screen that follows no flow.
        var error = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var site = await TestSite.StartAsync(new Dictionary<string, string?>
            {
                ["IdentityServer:Enabled"] = "false",
                ["BackOfficeLogin:" + setting] = value,
            }, TestContext.Current.CancellationToken);
        });
        Assert.Contains("BackOfficeLogin flows must be Auto, Form, IdentityServer, or Debug", error.ToString());
    }

    [Fact]
    public async Task Oidc_auto_linking_refuses_a_different_SID_sharing_an_existing_user_or_member_email_and_refuses_retired_accounts()
    {
        const string sid1 = "S-1-5-21-700-800-900-1001";
        const string sid2 = "S-1-5-21-700-800-900-2002";
        const string sharedMemberEmail = "shared.member@example.test";
        const string sharedUserEmail = "shared.user@example.test";

        await using var authority = await TestOidcAuthority.StartAsync(TestContext.Current.CancellationToken);
        await using var site = await TestSite.StartAsync(new Dictionary<string, string?>
        {
            ["IdentityServer:Enabled"] = "true",
            ["IdentityServer:Name"] = "Domain",
            ["IdentityServer:Authority"] = authority.Origin,
            ["IdentityServer:RequireHttpsMetadata"] = "false",
            ["IdentityServer:ClientId"] = "sso-site",
            ["Accounts:LinkByUserNameOnFirstSignIn"] = "false",
            ["IdentityServer:BackOfficeAutoLink:AutoLinkExternalAccount"] = "true",
            ["IdentityServer:BackOfficeAutoLink:DefaultUserGroups:0"] = "editor",
            ["IdentityServer:MemberAutoLink:AutoLinkExternalAccount"] = "true",
        }, TestContext.Current.CancellationToken);

        var externalLogins = site.Services.GetRequiredService<IExternalLoginWithKeyService>();
        var memberService = site.Services.GetRequiredService<IMemberService>();
        var userService = site.Services.GetRequiredService<IUserService>();

        var unlinked = await site.CreateUserAsync("handmade", "handmade@example.test", "Hand Made");
        using (var scope = site.Services.CreateScope())
        {
            var manager = scope.ServiceProvider.GetRequiredService<IBackOfficeSignInManager>();
            var attempt = await manager.ExternalLoginSignInAsync(
                BuildExternalLoginInfo("Umbraco.Domain", sid2, "Other", unlinked.Email), isPersistent: false);
            Assert.True(attempt.IsNotAllowed);
            Assert.Empty(externalLogins.GetExternalLogins(unlinked.Key));
        }

        // ── 1. Members: Member A (SID-1) auto-links/creates shared.member@example.test; Member B (SID-2) with the same email is refused ──
        authority.SetUser(sid1, "DOMAIN\\member.a", "Member A", sharedMemberEmail);
        var memberAResult = await RunOidcFlowAsync(
            site,
            authority,
            "/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Domain&returnUrl=%2Fwelcome%2F",
            TestContext.Current.CancellationToken);
        Assert.False(QueryHelpers.ParseQuery(memberAResult.FinalLocation.Query).ContainsKey(SsoRefusal.DeniedParameter),
            memberAResult.FinalLocation.ToString());

        var memberA = memberService.GetByEmail(sharedMemberEmail);
        Assert.NotNull(memberA);
        var memberALogins = externalLogins.GetExternalLogins(memberA.Key).ToArray();
        Assert.Single(memberALogins);
        Assert.Equal(sid1, memberALogins[0].ProviderKey);

        // Member B signs in via OIDC with SID-2 and the exact same email: refused at OIDC callback, never linked onto Member A.
        authority.SetUser(sid2, "DOMAIN\\member.b", "Member B", sharedMemberEmail);
        var memberBResult = await RunOidcFlowAsync(
            site,
            authority,
            "/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Domain&returnUrl=%2Fwelcome%2F",
            TestContext.Current.CancellationToken);
        var memberBQuery = QueryHelpers.ParseQuery(memberBResult.FinalLocation.Query);
        Assert.True(memberBQuery.ContainsKey(SsoRefusal.DeniedParameter), memberBResult.FinalLocation.ToString());
        Assert.Contains("different Windows identity", memberBQuery[SsoRefusal.DeniedParameter].ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal([sid1], externalLogins.GetExternalLogins(memberA.Key).Select(l => l.ProviderKey));
        Assert.Empty(externalLogins.Find("UmbracoMembers.Domain", sid2));

        // Direct IMemberSignInManager.ExternalLoginSignInAsync call is also refused without overwriting or adding SID-2.
        using (var scope = site.Services.CreateScope())
        {
            var memberSignIn = scope.ServiceProvider.GetRequiredService<IMemberSignInManager>();
            var directMemberB = await memberSignIn.ExternalLoginSignInAsync(
                BuildExternalLoginInfo("UmbracoMembers.Domain", sid2, "Member B", sharedMemberEmail),
                isPersistent: false);
            Assert.False(directMemberB.Succeeded);
            Assert.True(directMemberB.IsNotAllowed);
        }
        Assert.Equal([sid1], externalLogins.GetExternalLogins(memberA.Key).Select(l => l.ProviderKey));
        Assert.Empty(externalLogins.Find("UmbracoMembers.Domain", sid2));

        // Deleting Member A in the backoffice retires it. Member A's own identity is then refused at the callback, and
        // no new member takes the address that the retirement freed.
        using (var scope = site.Services.CreateScope())
        {
            var editing = scope.ServiceProvider.GetRequiredService<IMemberEditingService>();
            Assert.True((await editing.DeleteAsync(memberA.Key, Constants.Security.SuperUserKey)).Success);
        }
        Assert.Equal(sid1, memberService.GetById(memberA.Key)!.Username);
        Assert.Null(memberService.GetByEmail(sharedMemberEmail));
        authority.SetUser(sid1, "DOMAIN\\member.a", "Member A", sharedMemberEmail);
        var retiredMemberResult = await RunOidcFlowAsync(
            site,
            authority,
            "/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Domain&returnUrl=%2Fwelcome%2F",
            TestContext.Current.CancellationToken);
        var retiredMemberQuery = QueryHelpers.ParseQuery(retiredMemberResult.FinalLocation.Query);
        Assert.True(retiredMemberQuery.ContainsKey(SsoRefusal.DeniedParameter), retiredMemberResult.FinalLocation.ToString());
        Assert.Contains("retired", retiredMemberQuery[SsoRefusal.DeniedParameter].ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Null(memberService.GetByEmail(sharedMemberEmail));
        Assert.Equal([sid1], externalLogins.GetExternalLogins(memberA.Key).Select(l => l.ProviderKey));

        // ── 2. BackOffice Users: User A (SID-1) links shared.user@example.test; User B (SID-2) with the same email is refused ──
        string backOfficeStartUrl = BackOfficeStartUrl(site);

        authority.SetUser(sid1, "DOMAIN\\user.a", "User A", sharedUserEmail);
        var userAResult = await RunOidcFlowAsync(site, authority, backOfficeStartUrl, TestContext.Current.CancellationToken);
        Assert.False(QueryHelpers.ParseQuery(userAResult.FinalLocation.Query).ContainsKey(SsoRefusal.DeniedParameter),
            userAResult.FinalLocation.ToString());

        var userA = userService.GetByEmail(sharedUserEmail);
        Assert.NotNull(userA);
        Assert.Equal([sid1], externalLogins.GetExternalLogins(userA.Key).Select(l => l.ProviderKey));

        // User B signs in via OIDC with SID-2 and the exact same email: refused via SsoRefusal, never linked onto User A.
        authority.SetUser(sid2, "DOMAIN\\user.b", "User B", sharedUserEmail);
        var userBResult = await RunOidcFlowAsync(site, authority, backOfficeStartUrl, TestContext.Current.CancellationToken);
        var userBQuery = QueryHelpers.ParseQuery(userBResult.FinalLocation.Query);
        Assert.True(userBQuery.ContainsKey(SsoRefusal.DeniedParameter), userBResult.FinalLocation.ToString());
        Assert.Contains("different Windows identity", userBQuery[SsoRefusal.DeniedParameter].ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal([sid1], externalLogins.GetExternalLogins(userA.Key).Select(l => l.ProviderKey));
        Assert.Empty(externalLogins.Find("Umbraco.Domain", sid2));

        // Direct IBackOfficeSignInManager.ExternalLoginSignInAsync call is also refused without overwriting or adding SID-2.
        using (var scope = site.Services.CreateScope())
        {
            var backOfficeSignIn = scope.ServiceProvider.GetRequiredService<IBackOfficeSignInManager>();
            var directUserB = await backOfficeSignIn.ExternalLoginSignInAsync(
                BuildExternalLoginInfo("Umbraco.Domain", sid2, "User B", sharedUserEmail),
                isPersistent: false);
            Assert.False(directUserB.Succeeded);
            Assert.True(directUserB.IsNotAllowed);
        }
        Assert.Equal([sid1], externalLogins.GetExternalLogins(userA.Key).Select(l => l.ProviderKey));
        Assert.Empty(externalLogins.Find("Umbraco.Domain", sid2));

        // Retiring User A also blocks User A's own SID from signing back in via OIDC.
        Assert.Equal(UserOperationStatus.Success, await userService.DeleteAsync(Constants.Security.SuperUserKey, userA.Key));
        authority.SetUser(sid1, "DOMAIN\\user.a", "User A", sharedUserEmail);
        var retiredUserResult = await RunOidcFlowAsync(site, authority, backOfficeStartUrl, TestContext.Current.CancellationToken);
        var retiredQuery = QueryHelpers.ParseQuery(retiredUserResult.FinalLocation.Query);
        Assert.True(retiredQuery.ContainsKey(SsoRefusal.DeniedParameter), retiredUserResult.FinalLocation.ToString());
        Assert.Contains("retired", retiredQuery[SsoRefusal.DeniedParameter].ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Under_the_shipped_defaults_a_hand_made_user_is_refused_and_a_hand_made_member_is_claimed_by_its_email()
    {
        await using var authority = await TestOidcAuthority.StartAsync(TestContext.Current.CancellationToken);
        // Nothing but what a site must set to sign in through a server: every account setting is the shipped default.
        await using var site = await TestSite.StartAsync(new Dictionary<string, string?>
        {
            ["IdentityServer:Enabled"] = "true",
            ["IdentityServer:Name"] = "Domain",
            ["IdentityServer:Authority"] = authority.Origin,
            ["IdentityServer:RequireHttpsMetadata"] = "false",
            ["IdentityServer:ClientId"] = "sso-site",
        }, TestContext.Current.CancellationToken);

        var accounts = site.Services.GetRequiredService<IOptions<AccountsSettings>>().Value;
        Assert.Equal(AccountSource.Umbraco, accounts.BackOfficeUsersManagedBy);
        Assert.Equal(AccountSource.Umbraco, accounts.MembersManagedBy);
        Assert.True(accounts.LinkByUserNameOnFirstSignIn);
        var provider = site.Services.GetRequiredService<IOptions<IdentityServerSettings>>().Value;
        Assert.False(provider.BackOfficeAutoLink.AutoLinkExternalAccount);
        Assert.True(provider.MemberAutoLink.AutoLinkExternalAccount);

        var externalLogins = site.Services.GetRequiredService<IExternalLoginWithKeyService>();
        var memberService = site.Services.GetRequiredService<IMemberService>();
        var userService = site.Services.GetRequiredService<IUserService>();
        const string memberStart = "/umbraco/surface/MemberLogin/Login?provider=UmbracoMembers.Domain&returnUrl=%2Fwelcome%2F";

        // A backoffice user made by hand, with the person's account name and email. Backoffice auto-linking is off by
        // default and nothing else matches a name in Umbraco mode, so single sign-on does not open the account: Umbraco
        // sends the person to its login page, with no reason, and the user stays as it was.
        const string userSid = "S-1-5-21-710-810-910-1001";
        var user = await site.CreateUserAsync("handmade.editor", "handmade.editor@example.test", "Hand Made Editor");
        var users = userService.GetAll(0, int.MaxValue, out _).Count();
        authority.SetUser(userSid, "DOMAIN\\handmade.editor", "Hand Made Editor", "handmade.editor@example.test");
        var refused = await RunOidcFlowAsync(site, authority, BackOfficeStartUrl(site), TestContext.Current.CancellationToken);
        Assert.Equal("/umbraco/login", refused.FinalLocation.AbsolutePath);
        var refusedQuery = QueryHelpers.ParseQuery(refused.FinalLocation.Query);
        Assert.False(refusedQuery.ContainsKey(SsoRefusal.DeniedParameter), refused.FinalLocation.ToString());
        Assert.Empty(externalLogins.GetExternalLogins(user.Key));
        Assert.Empty(externalLogins.Find("Umbraco.Domain", userSid));
        Assert.Null((await userService.GetAsync(user.Key))!.LastLoginDate);
        Assert.Equal(users, userService.GetAll(0, int.MaxValue, out _).Count());
        // The login page drops the provider from the request it resumes, so a password finishes the sign-in instead of
        // starting single sign-on again.
        using (var client = site.CreateClient())
        using (var login = await client.GetAsync(refused.FinalLocation.PathAndQuery, TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            var form = new Uri(site.Address, login.Headers.Location!);
            Assert.Equal("/umbraco/login", form.AbsolutePath);
            var resumed = new Uri(site.Address, QueryHelpers.ParseQuery(form.Query)["ReturnUrl"].ToString());
            Assert.Equal("/umbraco/management/api/v1/security/back-office/authorize", resumed.AbsolutePath);
            var resumedQuery = QueryHelpers.ParseQuery(resumed.Query);
            Assert.False(resumedQuery.ContainsKey("identity_provider"));
            Assert.Equal("bo-state-1", resumedQuery["state"].ToString());
        }

        // Once the identity is linked to the user, as linking from the profile or adding the user from the directory
        // does, the same sign-in opens the account.
        using (var scope = site.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<AccountProvisioning>().LinkAsync(user.Key, userSid, ["Umbraco.Domain"]);
        var opened = await RunOidcFlowAsync(site, authority, BackOfficeStartUrl(site), TestContext.Current.CancellationToken);
        Assert.Equal("/umbraco/oauth_complete", opened.FinalLocation.AbsolutePath);
        Assert.True(QueryHelpers.ParseQuery(opened.FinalLocation.Query).ContainsKey("code"), opened.FinalLocation.ToString());
        Assert.NotNull((await userService.GetAsync(user.Key))!.LastLoginDate);
        Assert.Equal(users, userService.GetAll(0, int.MaxValue, out _).Count());

        // A member made by hand with the person's email. Member auto-linking is on by default, so Umbraco links the
        // member that has the email to the identity and signs the person in. No second member is made.
        const string memberSid = "S-1-5-21-710-810-910-2002";
        var member = site.CreateMember("handmade.member", "handmade.member@example.test", "Hand Made Member");
        Assert.Null(member.LastLoginDate);
        var members = memberService.GetAll(0, int.MaxValue, out _).Count();
        authority.SetUser(memberSid, "DOMAIN\\handmade.member", "Hand Made Member", "handmade.member@example.test");
        var claimed = await RunOidcFlowAsync(site, authority, memberStart, TestContext.Current.CancellationToken);
        Assert.False(QueryHelpers.ParseQuery(claimed.FinalLocation.Query).ContainsKey(SsoRefusal.DeniedParameter), claimed.FinalLocation.ToString());
        Assert.Equal([memberSid], externalLogins.GetExternalLogins(member.Key).Select(login => login.ProviderKey));
        Assert.Equal(members, memberService.GetAll(0, int.MaxValue, out _).Count());
        Assert.Equal("handmade.member", memberService.GetById(member.Key)!.Username);
        Assert.NotNull(memberService.GetById(member.Key)!.LastLoginDate);

        // A member made by hand whose username is the person's account name, under another address. Umbraco matches on
        // the email alone, so the member made by hand is passed over and the person gets a new member, named by their
        // email.
        const string namedSid = "S-1-5-21-710-810-910-3003";
        var named = site.CreateMember("named.member", "another.address@example.test", "Named Member");
        authority.SetUser(namedSid, "DOMAIN\\named.member", "Named Member", "named.member@example.test");
        var created = await RunOidcFlowAsync(site, authority, memberStart, TestContext.Current.CancellationToken);
        Assert.False(QueryHelpers.ParseQuery(created.FinalLocation.Query).ContainsKey(SsoRefusal.DeniedParameter), created.FinalLocation.ToString());
        Assert.Empty(externalLogins.GetExternalLogins(named.Key));
        Assert.Null(memberService.GetById(named.Key)!.LastLoginDate);
        var second = memberService.GetByEmail("named.member@example.test");
        Assert.NotNull(second);
        Assert.NotEqual(named.Key, second.Key);
        Assert.Equal("named.member@example.test", second.Username);
        Assert.Equal([namedSid], externalLogins.GetExternalLogins(second.Key).Select(login => login.ProviderKey));
        Assert.NotNull(second.LastLoginDate);
        Assert.Equal(members + 2, memberService.GetAll(0, int.MaxValue, out _).Count());
    }

    /// <summary>The request the backoffice makes to sign in through the provider, with a PKCE challenge of its own.</summary>
    private static string BackOfficeStartUrl(TestSite site)
    {
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        return "/umbraco/management/api/v1/security/back-office/authorize" + QueryString.Create(new Dictionary<string, string?>
        {
            ["client_id"] = "umbraco-back-office",
            ["redirect_uri"] = site.Origin + "/umbraco/oauth_complete",
            ["response_type"] = "code",
            ["scope"] = "openid",
            ["state"] = "bo-state-1",
            ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["code_challenge_method"] = "S256",
            ["identity_provider"] = "Umbraco.Domain",
        });
    }

    private static ExternalLoginInfo BuildExternalLoginInfo(string provider, string providerKey, string name, string email)
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, providerKey),
            new Claim(ClaimTypes.Name, name),
            new Claim(ClaimTypes.Email, email),
        ], provider);
        return new ExternalLoginInfo(new ClaimsPrincipal(identity), provider, providerKey, provider);
    }

    private static async Task<(Uri FinalLocation, List<string> Cookies)> RunOidcFlowAsync(
        TestSite site,
        TestOidcAuthority authority,
        string startRelativeUrl,
        CancellationToken cancellationToken)
    {
        var siteCookies = new Dictionary<string, string>(StringComparer.Ordinal);
        using var siteClient = site.CreateClient();
        using var authorityClient = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false })
        {
            BaseAddress = authority.Address,
            Timeout = TimeSpan.FromSeconds(30),
        };

        Uri current = new(site.Address, startRelativeUrl);
        for (int hop = 0; hop < 8; hop++)
        {
            bool isAuthority = string.Equals(current.GetLeftPart(UriPartial.Authority), authority.Origin, StringComparison.OrdinalIgnoreCase);
            bool isSite = string.Equals(current.GetLeftPart(UriPartial.Authority), site.Origin, StringComparison.OrdinalIgnoreCase);
            if (!isAuthority && !isSite)
                return (current, siteCookies.Select(kv => $"{kv.Key}={kv.Value}").ToList());

            using var request = new HttpRequestMessage(HttpMethod.Get, current.PathAndQuery);
            if (isSite && siteCookies.Count > 0)
                request.Headers.Add("Cookie", string.Join("; ", siteCookies.Select(kv => $"{kv.Key}={kv.Value}")));

            using var response = isAuthority
                ? await authorityClient.SendAsync(request, cancellationToken)
                : await siteClient.SendAsync(request, cancellationToken);

            if (isSite && response.Headers.TryGetValues("Set-Cookie", out var setCookies))
            {
                foreach (var header in setCookies)
                {
                    var nameValue = header.Split(';', 2)[0];
                    int eq = nameValue.IndexOf('=');
                    if (eq <= 0) continue;
                    string cookieName = nameValue[..eq];
                    string cookieVal = nameValue[(eq + 1)..];
                    if (string.IsNullOrEmpty(cookieVal)) siteCookies.Remove(cookieName);
                    else siteCookies[cookieName] = cookieVal;
                }
            }

            if (response.Headers.Location is not { } next)
                return (current, siteCookies.Select(kv => $"{kv.Key}={kv.Value}").ToList());

            var resolvedNext = next.IsAbsoluteUri ? next : new Uri(current, next);
            // When the unattended test database has no published content pages, MemberLoginController generates
            // /umbraco/surface/MemberLogin/Login?ufprt=... for UmbExternalLoginController.ExternalLoginCallback;
            // route that encrypted surface callback directly to UmbExternalLogin/ExternalLoginCallback.
            if (string.Equals(resolvedNext.GetLeftPart(UriPartial.Authority), site.Origin, StringComparison.OrdinalIgnoreCase)
                && QueryHelpers.ParseQuery(resolvedNext.Query).ContainsKey("ufprt"))
            {
                resolvedNext = new Uri(site.Address, "/umbraco/surface/UmbExternalLogin/ExternalLoginCallback");
            }

            // Stop once the flow redirects to a non-protocol page (such as /, /welcome/, /umbraco/login, /umbraco/logout, or /umbraco/oauth_complete).
            if (string.Equals(resolvedNext.GetLeftPart(UriPartial.Authority), site.Origin, StringComparison.OrdinalIgnoreCase)
                && !resolvedNext.AbsolutePath.StartsWith("/signin-oidc/", StringComparison.OrdinalIgnoreCase)
                && !resolvedNext.AbsolutePath.Contains("ExternalLoginCallback", StringComparison.OrdinalIgnoreCase)
                && !resolvedNext.AbsolutePath.Equals("/umbraco/management/api/v1/security/back-office/authorize", StringComparison.OrdinalIgnoreCase))
            {
                return (resolvedNext, siteCookies.Select(kv => $"{kv.Key}={kv.Value}").ToList());
            }

            current = resolvedNext;
        }

        throw new InvalidOperationException($"OIDC flow did not settle within 8 redirects; last URI: {current}");
    }

    private sealed class TestOidcAuthority(WebApplication app, TestOidcAuthority.MutableProfiles profiles) : IAsyncDisposable
    {
        public Uri Address { get; } = new(app.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.Single());
        public string Origin => Address.GetLeftPart(UriPartial.Authority);

        public void SetUser(string sid, string accountName, string displayName, string email) =>
            profiles.Current = new global::IdentityServer.UserProfile
            {
                Subject = sid,
                Username = accountName.Contains('\\') ? accountName[(accountName.IndexOf('\\') + 1)..] : accountName,
                AccountName = accountName,
                DisplayName = displayName,
                Email = email,
            };

        public static async Task<TestOidcAuthority> StartAsync(CancellationToken cancellationToken)
        {
            var profiles = new MutableProfiles();
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["IdentityServer:ServerUri"] = "*",
                ["IdentityServer:PersistKeys"] = "false",
                ["IdentityServer:Hosts:0"] = "http://127.0.0.1",
                ["IdentityServer:Hosts:1"] = "http://localhost",
                ["IdentityServer:Clients:0:ClientId"] = "sso-site",
                ["IdentityServer:Directory:Provider"] = "ActiveDirectory",
                ["IdentityServer:Directory:Server"] = "ldaps://directory.example",
                ["IdentityServer:Directory:BaseDn"] = "dc=example",
                ["IdentityServer:Directory:Realm"] = "EXAMPLE.COM",
            });

            builder.Services.AddSingleton(profiles);
            global::IdentityServer.IdentityServerExtensions.AddIdentityServer(builder.Services, builder.Configuration);
            builder.Services.Replace(ServiceDescriptor.Singleton<global::IdentityServer.IUserProfileProvider>(profiles));
            builder.Services.AddTransient<StubNegotiateHandler>();
            builder.Services.PostConfigure<AuthenticationOptions>(options =>
                options.Schemes.Single(s => s.Name == NegotiateDefaults.AuthenticationScheme).HandlerType = typeof(StubNegotiateHandler));

            var app = builder.Build();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            await app.StartAsync(cancellationToken);
            return new TestOidcAuthority(app, profiles);
        }

        public async ValueTask DisposeAsync()
        {
            await app.StopAsync(CancellationToken.None);
            await app.DisposeAsync();
        }

        public sealed class MutableProfiles : global::IdentityServer.IUserProfileProvider
        {
            public global::IdentityServer.UserProfile Current { get; set; } = new()
            {
                Subject = "S-1-5-21-1-2-3-1000",
                Username = "default",
                AccountName = "DOMAIN\\default",
                DisplayName = "Default",
                Email = "default@example.test",
            };

            public global::IdentityServer.UserProfile GetProfile(ClaimsPrincipal principal, bool includeGroups) => Current;
        }

        private sealed class StubNegotiateHandler(
            IOptionsMonitor<AuthenticationSchemeOptions> options,
            ILoggerFactory logger,
            UrlEncoder encoder,
            MutableProfiles profiles) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
        {
            protected override Task<AuthenticateResult> HandleAuthenticateAsync()
            {
                var identity = new GenericIdentity(profiles.Current.AccountName, "Kerberos");
                var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name);
                return Task.FromResult(AuthenticateResult.Success(ticket));
            }
        }
    }
}
