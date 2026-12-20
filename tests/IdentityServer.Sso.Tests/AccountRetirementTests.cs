namespace IdentityServer.Sso.Tests;

public sealed class AccountRetirementTests
{
    [Theory]
    [InlineData("S-1-5-21-1004336348-1177238915-682003330-1001", true)]
    [InlineData("s-1-5-21-100-200-300-1001", true)]
    [InlineData("S-1-5-18", true)]
    [InlineData("S-1", false)]
    [InlineData("S-1-", false)]
    [InlineData("S-1-5-21-x", false)]
    [InlineData("S-2-5-21", false)]
    [InlineData(" S-1-5-21-100", false)]
    [InlineData("EXAMPLE\\S-1-5-21-100", false)]
    // The address a local account signs in with starts with its SID and is no SID.
    [InlineData("S-1-5-21-100-200-300-1001@localhost", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_a_whole_Windows_security_identifier_counts_as_one(string? value, bool expected)
        => Assert.Equal(expected, AccountRetirement.IsWindowsSid(value));

    [Theory]
    [InlineData("S-1-5-21-100-200-300-1001", true)]
    [InlineData("retired-0f8fad5bd9cb469fa16570867728950e", true)]
    [InlineData("RETIRED-0f8fad5bd9cb469fa16570867728950e", true)]
    [InlineData("retired", false)]
    [InlineData("not-retired-yet", false)]
    [InlineData("test.user", false)]
    [InlineData("test.user@example.test", false)]
    [InlineData("S-1-5-21-100-200-300-1001@retired.invalid", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_a_SID_or_the_retired_prefix_marks_a_retired_username(string? username, bool expected)
        => Assert.Equal(expected, AccountRetirement.IsRetired(username));
}
