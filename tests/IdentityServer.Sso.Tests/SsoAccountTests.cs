using System.Security.Claims;

namespace IdentityServer.Sso.Tests;

public sealed class SsoAccountTests
{
    private const string Sid = "S-1-5-21-100-200-300-1001";

    [Fact]
    public void An_account_is_read_from_the_claims_the_identity_server_sends()
    {
        var account = SsoAccount.FromPrincipal(Principal(
            new Claim(ClaimTypes.NameIdentifier, Sid),
            new Claim(ClaimTypes.WindowsAccountName, "EXAMPLE\\Test.User"),
            new Claim(ClaimTypes.Name, "Test User"),
            new Claim(ClaimTypes.Email, " test.user@example.test "),
            new Claim(ClaimTypes.GivenName, "Test"),
            new Claim(ClaimTypes.Surname, "User"),
            new Claim(ClaimTypes.Role, "EXAMPLE\\Report Users"),
            new Claim(ClaimTypes.Role, "example\\report users"),
            new Claim(ClaimTypes.Role, " "),
            new Claim(ClaimTypes.Role, "EXAMPLE\\Editors")));

        Assert.Equal(Sid, account.ProviderKey);
        Assert.Equal("EXAMPLE\\Test.User", account.AccountName);
        Assert.Equal("Test.User", account.UserName);
        Assert.Equal("Test User", account.DisplayName);
        Assert.Equal("test.user@example.test", account.Email);
        Assert.Equal("Test", account.GivenName);
        Assert.Equal("User", account.Surname);
        // A group the server lists twice, or leaves blank, is one group or none.
        Assert.Equal(new[] { "EXAMPLE\\Report Users", "EXAMPLE\\Editors" }, account.Groups);
    }

    [Fact]
    public void Standard_OpenID_Connect_claim_names_are_read_where_the_dotnet_claim_types_are_missing()
    {
        var account = SsoAccount.FromPrincipal(Principal(
            new Claim("sub", Sid),
            new Claim("preferred_username", "EXAMPLE\\test.user"),
            new Claim("name", "Test User"),
            new Claim("email", "test.user@example.test"),
            new Claim("given_name", "Test"),
            new Claim("family_name", "User"),
            new Claim("role", "Report Users"),
            new Claim("roles", "Editors")));

        Assert.Equal(Sid, account.ProviderKey);
        Assert.Equal("EXAMPLE\\test.user", account.AccountName);
        Assert.Equal("test.user", account.UserName);
        Assert.Equal("Test User", account.DisplayName);
        Assert.Equal("test.user@example.test", account.Email);
        Assert.Equal("Test", account.GivenName);
        Assert.Equal("User", account.Surname);
        Assert.Equal(new[] { "Report Users", "Editors" }, account.Groups);
    }

    [Fact]
    public void Details_the_identity_server_leaves_out_or_blank_are_absent()
    {
        var account = SsoAccount.FromPrincipal(Principal(
            new Claim(ClaimTypes.NameIdentifier, Sid),
            new Claim(ClaimTypes.WindowsAccountName, "EXAMPLE\\test.user"),
            new Claim(ClaimTypes.Email, " "),
            new Claim(ClaimTypes.GivenName, "")));

        // Without a display name the account shows its user name.
        Assert.Equal("test.user", account.DisplayName);
        Assert.Null(account.Email);
        Assert.Null(account.GivenName);
        Assert.Null(account.Surname);
        Assert.Empty(account.Groups);
        Assert.Equal("test.user@localhost", account.EffectiveEmail);
    }

    [Fact]
    public void A_sign_in_without_any_name_is_named_by_its_SID_as_a_retired_account_is()
    {
        var account = SsoAccount.FromPrincipal(Principal(new Claim("sub", Sid), new Claim("email", "someone@example.test")));

        Assert.Equal(Sid, account.AccountName);
        Assert.Equal(Sid, account.UserName);
        Assert.Equal(Sid, account.DisplayName);
        Assert.False(account.IsDomainAccount);
        // The username a new member would get is the SID, which is the name retirement gives an account. Account
        // provisioning therefore makes no account for such a sign-in.
        Assert.Equal(Sid, account.NormalizedUserName);
        Assert.True(AccountRetirement.IsRetired(account.NormalizedUserName));
        // A backoffice user is named by its address, which is no retired name, with or without an email claim.
        Assert.False(AccountRetirement.IsRetired(account.EffectiveEmail));
        Assert.False(AccountRetirement.IsRetired((account with { Email = null }).EffectiveEmail));
    }

    [Fact]
    public void A_principal_without_a_subject_is_refused()
    {
        var error = Assert.Throws<InvalidOperationException>(() => SsoAccount.FromPrincipal(Principal(
            new Claim("sub", " "),
            new Claim(ClaimTypes.WindowsAccountName, "EXAMPLE\\test.user"),
            new Claim(ClaimTypes.Email, "test.user@example.test"))));
        Assert.Contains("subject", error.Message);
    }

    [Fact]
    public void Only_an_account_of_another_domain_than_this_machine_is_a_domain_account()
    {
        static bool IsDomainAccount(string accountName) => SsoAccount.FromPrincipal(Principal(
            new Claim(ClaimTypes.NameIdentifier, Sid),
            new Claim(ClaimTypes.WindowsAccountName, accountName))).IsDomainAccount;

        // No machine is named as its own name with a suffix, whatever the machine running the tests is called.
        Assert.True(IsDomainAccount(Environment.MachineName + "-DOMAIN\\test.user"));
        Assert.False(IsDomainAccount(Environment.MachineName + "\\test.user"));
        Assert.False(IsDomainAccount(Environment.MachineName.ToLowerInvariant() + "\\test.user"));
        Assert.False(IsDomainAccount("NT AUTHORITY\\SYSTEM"));
        Assert.False(IsDomainAccount("nt authority\\Network Service"));
        // A name without a domain is taken as this machine's.
        Assert.False(IsDomainAccount("test.user"));
    }

    [Theory]
    [InlineData("EXAMPLE\\Report Users", true)]
    [InlineData("example\\report users", true)]
    [InlineData("Report Users", true)]
    [InlineData("REPORT USERS", true)]
    [InlineData("Local Group", true)]
    [InlineData("Report", false)]
    [InlineData("Users", false)]
    [InlineData("EXAMPLE", false)]
    [InlineData("OTHER\\Report Users", false)]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData(null, false)]
    public void An_Umbraco_group_matches_a_directory_group_by_its_full_or_bare_name_ignoring_case(string? umbracoGroup, bool expected)
    {
        var account = Account() with { Groups = ["EXAMPLE\\Report Users", "Local Group"] };
        Assert.Equal(expected, account.MatchesGroup(umbracoGroup));
    }

    [Theory]
    [InlineData("test.user", "test.user")]
    [InlineData("EXAMPLE\\Test.User", "Test.User")]
    [InlineData("Ren\u00e9e O'Brian", "ReneeOBrian")]
    [InlineData("EXAMPLE\\Zo\u00eb M\u00fcller-L\u00fcdenscheidt", "ZoeMuller-Ludenscheidt")]
    [InlineData("first_last+tag@example.test", "first_last+tag@example.test")]
    [InlineData("a b\tc/d:e", "abcde")]
    public void A_user_name_is_folded_to_the_characters_Identity_allows(string userName, string expected)
        => Assert.Equal(expected, SsoAccount.NormalizeUserName(userName));

    [Theory]
    [InlineData("S\u00f8ren", "Sren")]
    [InlineData("Stra\u00dfe", "Strae")]
    [InlineData("\u0141ukasz \u00c6gir", "ukaszgir")]
    public void A_letter_that_is_no_plain_letter_with_an_accent_is_dropped_from_a_user_name(string userName, string expected)
    {
        // Only an accent comes off a letter. A letter Unicode does not build from a plain one goes altogether, where a
        // reader would expect Soren and Strasse. Accounts were named this way, so the names must keep coming out the same.
        Assert.Equal(expected, SsoAccount.NormalizeUserName(userName));
    }

    [Fact]
    public void A_pre_created_account_may_carry_the_email_the_account_name_or_a_form_of_the_user_name()
    {
        var account = new SsoAccount(Sid, "EXAMPLE\\Ren\u00e9e", "Ren\u00e9e", "Ren\u00e9e", "renee@example.test", null, null, true, []);
        Assert.Equal("Renee", account.NormalizedUserName);
        Assert.Equal(
            ["renee@example.test", "EXAMPLE\\Ren\u00e9e", "Ren\u00e9e", "Renee", "Ren\u00e9e@localhost"],
            account.UserNameCandidates);
    }

    [Fact]
    public void A_user_name_candidate_is_listed_once_whatever_its_case_and_never_empty()
    {
        // A local account has no email, so the address Umbraco stores for it is the user@localhost form.
        var local = new SsoAccount(Sid, "MACHINE\\Test.User", "Test.User", "Test User", null, null, null, false, []);
        Assert.Equal("Test.User@localhost", local.EffectiveEmail);
        Assert.Equal(["Test.User@localhost", "MACHINE\\Test.User", "Test.User"], local.UserNameCandidates);

        // A user name without one character Identity allows folds to nothing, which names no account.
        var symbols = new SsoAccount(Sid, "EXAMPLE\\???", "???", "???", "symbols@example.test", null, null, true, []);
        Assert.Equal(["symbols@example.test", "EXAMPLE\\???", "???", "???@localhost"], symbols.UserNameCandidates);
    }

    [Fact]
    public void The_claims_an_account_writes_are_the_claims_it_is_read_from()
    {
        var account = new SsoAccount(Sid, "EXAMPLE\\Test.User", "Test.User", "Test User", "test.user@example.test", "Test", "User", true,
            ["EXAMPLE\\Report Users", "EXAMPLE\\Editors"]);
        var read = SsoAccount.FromPrincipal(Principal(account.ToClaims().ToArray()));

        Assert.Equal(account.ProviderKey, read.ProviderKey);
        Assert.Equal(account.AccountName, read.AccountName);
        Assert.Equal(account.UserName, read.UserName);
        Assert.Equal(account.DisplayName, read.DisplayName);
        Assert.Equal(account.Email, read.Email);
        Assert.Equal(account.GivenName, read.GivenName);
        Assert.Equal(account.Surname, read.Surname);
        Assert.Equal(account.Groups, read.Groups);

        // A local account is written with its synthetic address, which is how the callback knows it for one.
        var local = account with { Email = null, GivenName = null, Surname = null, Groups = [] };
        var readLocal = SsoAccount.FromPrincipal(Principal(local.ToClaims().ToArray()));
        Assert.Equal("Test.User@localhost", readLocal.Email);
        Assert.Null(readLocal.GivenName);
        Assert.Null(readLocal.Surname);
        Assert.Empty(readLocal.Groups);
    }

    private static SsoAccount Account()
        => new(Sid, "EXAMPLE\\Test.User", "Test.User", "Test User", "test.user@example.test", null, null, true, []);

    private static ClaimsPrincipal Principal(params Claim[] claims) => new(new ClaimsIdentity(claims, "test"));
}
