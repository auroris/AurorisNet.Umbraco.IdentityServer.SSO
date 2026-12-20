using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Umbraco.Cms.Core;

namespace IdentityServer.Sso.Tests;

public sealed class EmbeddedIdentityServerSettingsTests
{
    [Theory]
    [InlineData(null, null, null, false, false)]
    [InlineData(null, "true", "", false, true)]
    [InlineData(null, "true", "https://idp.example", false, false)]
    [InlineData(null, "false", "", false, false)]
    [InlineData(null, null, null, true, true)]
    [InlineData("false", "true", "", true, false)]
    [InlineData("true", null, null, false, true)]
    public void An_unset_Enabled_runs_the_server_only_where_something_uses_it(
        string? enabled, string? siteEnabled, string? authority, bool hasClient, bool expected)
    {
        var values = new Dictionary<string, string?>
        {
            ["EmbeddedIdentityServer:Enabled"] = enabled,
            ["IdentityServer:Enabled"] = siteEnabled,
            ["IdentityServer:Authority"] = authority,
            ["IdentityServer:ClientId"] = "site",
        };
        if (hasClient) values["EmbeddedIdentityServer:Clients:0:ClientId"] = "other-application";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values.Where(value => value.Value is not null)).Build();
        Assert.Equal(expected, EmbeddedIdentityServerSettings.IsEnabled(configuration));
    }

    [Fact]
    public void Settings_are_validated_before_the_site_starts()
    {
        var validator = new EmbeddedIdentityServerSettingsValidator(Options.Create(new IdentityServerSettings { Enabled = true, ClientId = "umbraco-backoffice" }));
        var result = validator.Validate(null, new EmbeddedIdentityServerSettings
        {
            Groups = ["(unclosed"],
            Clients =
            [
                new EmbeddedIdentityServerClient { ClientId = "app", RedirectUris = ["https://app.example/callback"] },
                new EmbeddedIdentityServerClient { ClientId = "APP", RedirectUris = ["/relative"] },
                new EmbeddedIdentityServerClient { ClientId = "umbraco-back-office", RedirectUris = ["https://app.example/#fragment"] },
                new EmbeddedIdentityServerClient { ClientId = "umbraco-backoffice" },
            ],
        });
        Assert.True(result.Failed);
        var failures = string.Join("\n", result.Failures!);
        Assert.Contains("(unclosed", failures);
        Assert.Contains("lists 'APP' more than once", failures);
        Assert.Contains("'/relative' must be an absolute", failures);
        Assert.Contains("client 'umbraco-back-office' uses a client id that belongs to Umbraco", failures);
        Assert.Contains("this site's own IdentityServer:ClientId", failures);
        Assert.Contains("needs at least one RedirectUris entry", failures);

        Assert.True(validator.Validate(null, new EmbeddedIdentityServerSettings
        {
            Clients = [new EmbeddedIdentityServerClient { ClientId = "app", RedirectUris = ["https://app.example/callback"] }],
        }).Succeeded);
    }

    [Fact]
    public void The_sites_own_client_id_must_not_be_one_of_Umbracos()
    {
        var embedded = new EmbeddedIdentityServerSettings();
        var result = Validator(new IdentityServerSettings { Enabled = true, ClientId = Constants.OAuthClientIds.BackOffice.ToUpperInvariant() })
            .Validate(null, embedded);
        Assert.True(result.Failed);
        Assert.Contains("belongs to Umbraco; choose another client id for this site", Assert.Single(result.Failures!));

        // A site that signs in at an external server has no client here, so its client id is not this server's to judge.
        Assert.True(Validator(new IdentityServerSettings { Enabled = true, Authority = "https://idp.example", ClientId = Constants.OAuthClientIds.BackOffice })
            .Validate(null, embedded).Succeeded);
    }

    [Fact]
    public void A_client_needs_an_id_and_absolute_http_addresses_without_a_fragment()
    {
        var result = Validator(new IdentityServerSettings()).Validate(null, new EmbeddedIdentityServerSettings
        {
            Clients =
            [
                new EmbeddedIdentityServerClient { ClientId = " ", RedirectUris = ["https://nameless.example/callback"] },
                new EmbeddedIdentityServerClient
                {
                    ClientId = "app",
                    RedirectUris = ["https://app.example/callback", "http://localhost:5000/callback", "ftp://app.example/callback", "app.example/callback"],
                    PostLogoutRedirectUris = ["https://app.example/signed-out", "/signed-out", "https://app.example/signed-out#top"],
                },
            ],
        });

        Assert.True(result.Failed);
        var failures = result.Failures!.ToArray();
        Assert.Equal(5, failures.Length);
        Assert.Contains("Every EmbeddedIdentityServer:Clients entry needs a ClientId.", failures);
        Assert.Contains(failures, failure => failure.Contains("client 'app' RedirectUris entry 'ftp://app.example/callback' must be an absolute http or https address"));
        Assert.Contains(failures, failure => failure.Contains("client 'app' RedirectUris entry 'app.example/callback' must be an absolute http or https address"));
        Assert.Contains(failures, failure => failure.Contains("client 'app' PostLogoutRedirectUris entry '/signed-out' must be an absolute http or https address"));
        Assert.Contains(failures, failure => failure.Contains("client 'app' PostLogoutRedirectUris entry 'https://app.example/signed-out#top' must be an absolute http or https address"));
    }

    [Theory]
    [InlineData("AccessTokenLifetime", 0, false)]
    [InlineData("IdentityTokenLifetime", -1, false)]
    [InlineData("AuthorizationCodeLifetime", 0, false)]
    [InlineData("AuthorizationCodeLifetime", 300, true)]
    public void A_token_lifetime_must_be_positive_when_set(string setting, int seconds, bool valid)
    {
        // Bound from configuration, as a site sets it.
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["EmbeddedIdentityServer:" + setting] = TimeSpan.FromSeconds(seconds).ToString(),
        }).Build();
        var settings = configuration.GetSection(EmbeddedIdentityServerSettings.SectionName).Get<EmbeddedIdentityServerSettings>()!;

        var result = Validator(new IdentityServerSettings()).Validate(null, settings);
        Assert.Equal(valid, result.Succeeded);
        if (!valid) Assert.Contains("token lifetimes must be positive", Assert.Single(result.Failures!));
    }

    [Fact]
    public void Legacy_key_and_directory_overrides_require_explicit_migration()
    {
        var validator = new EmbeddedIdentityServerSettingsValidator(Options.Create(new IdentityServerSettings()));
        var result = validator.Validate(null, new EmbeddedIdentityServerSettings
        {
            KeyPath = "old-signing.key", UseActiveDirectory = false,
        });
        Assert.True(result.Failed);
        Assert.Contains(result.Failures!, failure => failure.Contains("EmbeddedIdentityServer:DataPath"));
        Assert.Contains(result.Failures!, failure => failure.Contains("EmbeddedIdentityServer:UseActiveDirectory"));
    }

    [Fact]
    public void A_switched_off_server_is_not_validated()
        => Assert.True(new EmbeddedIdentityServerSettingsValidator(Options.Create(new IdentityServerSettings()))
            .Validate(null, new EmbeddedIdentityServerSettings { Enabled = false, Groups = ["(unclosed"] }).Succeeded);

    private static EmbeddedIdentityServerSettingsValidator Validator(IdentityServerSettings site) => new(Options.Create(site));
}
