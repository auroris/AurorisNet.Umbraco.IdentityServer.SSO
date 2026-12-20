using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.Extensions.Options;

namespace IdentityServer.Sso.Tests;

public sealed class IdentityServerSettingsTests
{
    // Every stored external login carries the scheme name, so a name that came out differently would orphan them all.
    [Theory]
    [InlineData("Domain", "Domain")]
    [InlineData("Identity Server", "IdentityServer")]
    [InlineData("Contoso SSO (2)", "ContosoSSO2")]
    [InlineData("  domain-login  ", "domainlogin")]
    [InlineData("***", "IdentityServer")]
    [InlineData("", "IdentityServer")]
    public void The_scheme_names_are_the_letters_and_digits_of_the_button_label(string name, string suffix)
    {
        var settings = new IdentityServerSettings { Name = name };
        Assert.Equal(suffix, settings.SchemeSuffix);
        Assert.Equal("Umbraco." + suffix, settings.BackOfficeScheme);
        Assert.Equal("UmbracoMembers." + suffix, settings.MemberScheme);

        // The login screens list the provider under the same names.
        var provider = Assert.Single(new SsoProviderCatalog(Options.Create(new IdentityServerSettings { Enabled = true, Name = name })).All);
        Assert.Equal(settings.BackOfficeScheme, provider.BackOfficeScheme);
        Assert.Equal(settings.MemberScheme, provider.MemberScheme);
    }

    [Fact]
    public void An_unnamed_provider_is_the_identity_server()
    {
        var settings = new IdentityServerSettings();
        Assert.Equal("Umbraco.IdentityServer", settings.BackOfficeScheme);
        Assert.Equal("UmbracoMembers.IdentityServer", settings.MemberScheme);
    }

    [Fact]
    public void The_standard_scopes_are_requested_unless_the_site_lists_its_own()
    {
        Assert.Equal(new[] { "openid", "profile", "email", "roles" }, new IdentityServerSettings().EffectiveScopes);
        Assert.Equal(new[] { "openid", "groups" }, new IdentityServerSettings { Scopes = ["openid", "groups"] }.EffectiveScopes);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("  ", true)]
    [InlineData("https://idp.example", false)]
    public void An_empty_authority_means_the_embedded_server(string authority, bool embedded)
    {
        var settings = new IdentityServerSettings { Enabled = true, Authority = authority };
        Assert.Equal(embedded, settings.UsesEmbeddedIdentityServer);
        Assert.Equal(embedded, EmbeddedIdentityServerDefaults.SignsInThroughEmbeddedServer(settings));
        // With neither audience switched on, nothing signs in through the server, so the site has no client there.
        Assert.False(EmbeddedIdentityServerDefaults.SignsInThroughEmbeddedServer(
            new IdentityServerSettings { Enabled = true, Authority = authority, BackOfficeEnabled = false, MemberEnabled = false }));
        Assert.False(EmbeddedIdentityServerDefaults.SignsInThroughEmbeddedServer(new IdentityServerSettings { Authority = authority }));
    }

    [Fact]
    public void Windows_authentication_is_available_unless_the_web_server_has_it_switched_off()
    {
        // Kestrel registers no integration and negotiates itself.
        Assert.True(new WindowsAuthenticationAvailability([]).IsAvailable);
        Assert.Null(new WindowsAuthenticationAvailability([]).Reason);
        Assert.True(new WindowsAuthenticationAvailability([new IntegratedAuth(true)]).IsAvailable);

        // The first registration decides, as it does for the Negotiate handler.
        var unavailable = new WindowsAuthenticationAvailability([new IntegratedAuth(false), new IntegratedAuth(true)]);
        Assert.False(unavailable.IsAvailable);
        Assert.NotNull(unavailable.Reason);
    }

    private sealed class IntegratedAuth(bool enabled) : IServerIntegratedAuth
    {
        public bool IsEnabled => enabled;
        public string AuthenticationScheme => "Windows";
    }
}
