using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityServer.Sso.Tests;

public sealed class SsoLoginUrlsTests
{
    [Theory]
    [InlineData("https://other.example/private")]
    [InlineData("//other.example/private")]
    [InlineData("/\\other.example/private")]
    [InlineData("relative/path")]
    [InlineData("/page\nLocation: https://other.example")]
    [InlineData("/sibling/page")]
    [InlineData("/wing-other/page")]
    [InlineData("/wing/%2e%2e/sibling")]
    [InlineData(null)]
    public void Unsafe_return_urls_fall_back_inside_the_current_application(string? target)
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = "/wing";
        Assert.Equal("/wing/", SsoLoginUrls.CleanReturnUrl(context, target));
    }

    [Fact]
    public void Fallback_keeps_page_parameters_but_success_removes_attempt_and_surface_transport_markers()
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = "/wing";
        const string original = "/wing/private/?id=4&tag=a&tag=b&culture=fr#details";
        var fallback = SsoLoginUrls.LocalMemberUrl(context, original, "SSO unavailable");
        Assert.Contains("sso-local=1", fallback);
        Assert.EndsWith("#details", fallback);
        Assert.Equal(original, SsoLoginUrls.CleanReturnUrl(context, QueryHelpers.AddQueryString(fallback, "ufprt", "encrypted-route")));
        Assert.Equal("/wing/private/?id=4", SsoLoginUrls.CleanReturnUrl(context, "~/private/?id=4"));
    }

    [Theory]
    [InlineData("/wing/private/?id=4&sso-local=1&sso-denied=Refused&ufprt=encrypted-route&tag=a", "/wing/private/?id=4&tag=a")]
    [InlineData("/wing/private/?sso-local=1&sso-denied=Refused", "/wing/private/")]
    [InlineData("/wing/private/?id=4", "/wing/private/?id=4")]
    [InlineData("/wing/private/", "/wing/private/")]
    public void A_page_without_a_fragment_loses_only_the_attempt_markers(string url, string expected)
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = "/wing";
        Assert.Equal(expected, SsoLoginUrls.CleanReturnUrl(context, url));
    }

    [Theory]
    [InlineData("/wing/app/callback?returnUrl=%2Fwing%2Forders%2F%3Fid%3D42", "/wing/orders/?id=42")]
    [InlineData("https://app.example/wing/app/callback?returnUrl=%2Fwing%2Forders%2F%3Fid%3D42", "/wing/orders/?id=42")]
    [InlineData("https://app.example/wing/app/callback?returnUrl=https%3A%2F%2Fother.example%2F", "/wing/")]
    [InlineData("/wing/app/callback?returnUrl=%2F%2Fother.example%2F", "/wing/")]
    [InlineData("/wing/app/callback?returnUrl=%2Fsibling%2Fpage", "/wing/")]
    [InlineData("/wing/app/callback", "/wing/")]
    [InlineData(null, "/wing/")]
    public void A_callback_address_gives_its_returnUrl_only_when_that_is_inside_the_application(string? redirectUri, string expected)
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = "/wing";
        Assert.Equal(expected, SsoLoginUrls.MemberReturnUrl(context, new AuthenticationProperties { RedirectUri = redirectUri }));
    }

    [Fact]
    public void Member_failure_recovers_the_page_from_protected_authentication_properties()
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = "/wing";
        var properties = new AuthenticationProperties { RedirectUri = "/wing/private/?ufprt=encrypted-route" };
        properties.Items[SsoLoginUrls.MemberReturnUrlProperty] = "/wing/private/?id=4";
        Assert.Equal("/wing/private/?id=4", SsoLoginUrls.MemberReturnUrl(context, properties));
        properties.Items[SsoLoginUrls.MemberReturnUrlProperty] = "//other.example/";
        Assert.Equal("/wing/", SsoLoginUrls.MemberReturnUrl(context, properties));
        // A failure that lost its state has no properties at all.
        Assert.Equal("/wing/", SsoLoginUrls.MemberReturnUrl(context, null));
    }
}
