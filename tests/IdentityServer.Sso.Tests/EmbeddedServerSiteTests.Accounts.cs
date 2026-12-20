using System.Globalization;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Umbraco.Cms.Core;
using Umbraco.Cms.Core.Models;
using Umbraco.Cms.Core.Models.Membership;
using Umbraco.Cms.Core.Services;
using Umbraco.Cms.Core.Services.OperationStatus;

namespace IdentityServer.Sso.Tests;

/// <summary>
/// The account policy on the site of <see cref="EmbeddedServerSite"/>: who a sign-in may become, which groups the
/// directory decides, and what a delete leaves behind. Each test uses accounts and identities of its own.
/// </summary>
public sealed partial class EmbeddedServerSiteTests
{
    [Fact]
    public async Task A_group_pattern_keeps_the_directory_from_granting_or_revoking_other_backoffice_groups()
    {
        using var scope = Site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var userGroups = scope.ServiceProvider.GetRequiredService<IUserGroupService>();
        var all = (await userGroups.GetAllAsync(0, int.MaxValue)).Items.ToArray();
        var administrators = all.Single(group => group.Alias == Constants.Security.AdminGroupAlias);
        var editors = all.Single(group => group.Key == Constants.Security.EditorGroupKey);
        var managed = all.Single(group => group.Name == "Sso Editors");
        const string email = "pattern.editor@example.test";
        var account = Account("S-1-5-21-100-200-300-4101", "DOMAIN\\pattern.editor", email);
        IEnumerable<Guid> Held() => users.GetByEmail(email)!.Groups.Select(group => group.Key).Order();

        await WithAccountPolicyAsync(settings =>
        {
            settings.BackOfficeUsersManagedBy = AccountSource.ActiveDirectory;
            settings.ActiveDirectoryGroupPattern = "^Sso .*$";
        }, async () =>
        {
            // Directory groups named after Umbraco groups outside the pattern open nothing, Administrators least of all.
            var outsider = Account("S-1-5-21-100-200-300-4102", "DOMAIN\\pattern.outsider", "pattern.outsider@example.test");
            var refused = await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(
                outsider with { Groups = ["DOMAIN\\" + administrators.Name, "DOMAIN\\" + editors.Name] }, Domain));
            Assert.False(refused.Allowed);
            Assert.Equal("unauthorized", refused.Status);
            Assert.Null(users.GetByEmail("pattern.outsider@example.test"));

            // Beside a managed group they are passed over: the person gets the managed group and no other.
            Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(
                account with { Groups = ["DOMAIN\\" + administrators.Name, "DOMAIN\\" + managed.Name] }, Domain)));
            Assert.Equal([managed.Key], Held());

            // An administrator adds the person to Editors by hand. When the directory then takes its own group away,
            // the membership made by hand stays, and still lets the person in.
            var user = users.GetByEmail(email)!;
            Assert.True((await userGroups.UpdateUserGroupsOnUsersAsync(
                userKeys: new HashSet<Guid> { user.Key },
                userGroupKeys: new HashSet<Guid> { managed.Key, editors.Key },
                performingUserKey: Constants.Security.SuperUserKey)).Success);
            Assert.Equal(new[] { managed.Key, editors.Key }.Order(), Held());
            Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));
            Assert.Equal([editors.Key], Held());
        });
    }

    [Fact]
    public async Task A_group_pattern_keeps_the_directory_from_granting_or_revoking_other_member_groups()
    {
        using var scope = Site.Services.CreateScope();
        var members = scope.ServiceProvider.GetRequiredService<IMemberService>();
        var memberGroups = scope.ServiceProvider.GetRequiredService<IMemberGroupService>();
        // A member group the directory does not manage, beside the managed "Sso Members" the site was configured with.
        if (await memberGroups.GetByNameAsync("Staff") is null)
            await memberGroups.CreateAsync(new MemberGroup { Name = "Staff" });
        Assert.NotNull(await memberGroups.GetByNameAsync("Staff"));
        const string email = "pattern.member@example.test";
        var account = Account("S-1-5-21-100-200-300-4201", "DOMAIN\\pattern.member", email);
        IEnumerable<string> Roles() => members.GetAllRoles(members.GetByEmail(email)!.Id);

        await WithAccountPolicyAsync(settings =>
        {
            settings.MembersManagedBy = AccountSource.ActiveDirectory;
            settings.ActiveDirectoryGroupPattern = "^Sso .*$";
        }, async () =>
        {
            // A directory group named after a member group outside the pattern admits nobody.
            var refused = await Site.ProvisionAsync(p => p.ProvisionMemberAsync(account with { Groups = ["DOMAIN\\Staff"] }, DomainMembers));
            Assert.False(refused.Allowed);
            Assert.Equal("unauthorized", refused.Status);
            Assert.Null(members.GetByEmail(email));

            // Beside a managed group it is passed over.
            Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionMemberAsync(
                account with { Groups = ["DOMAIN\\Staff", "DOMAIN\\Sso Members"] }, DomainMembers)));
            Assert.Equal(["Sso Members"], Roles());

            // A membership made by hand outlives the directory's revocation of its own group, and still admits the member.
            members.AssignRoles([members.GetByEmail(email)!.Username], ["Staff"]);
            Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionMemberAsync(account, DomainMembers)));
            Assert.Equal(["Staff"], Roles());

            // With that gone as well, nothing admits the member any more.
            members.DissociateRoles([members.GetByEmail(email)!.Username], ["Staff"]);
            var revoked = await Site.ProvisionAsync(p => p.ProvisionMemberAsync(account, DomainMembers));
            Assert.False(revoked.Allowed);
            Assert.Equal("unauthorized", revoked.Status);
        });
    }

    [Fact]
    public async Task With_name_matching_off_only_a_linked_identity_opens_an_account()
    {
        const string sid = "S-1-5-21-100-200-300-4301";
        var user = await Site.CreateUserAsync("unlinked.user", "unlinked.user@example.invalid", "Unlinked User");
        var account = Account(sid, "DOMAIN\\unlinked.user", "unlinked.user@example.invalid");
        using var scope = Site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        var externalLogins = scope.ServiceProvider.GetRequiredService<IExternalLoginWithKeyService>();
        var notLinked = ProvisioningResult.NotFound(AccountProvisioning.NotLinkedReason);

        await WithAccountPolicyAsync(settings => settings.LinkByUserNameOnFirstSignIn = false, async () =>
        {
            // The username and the email both fit, and that opens nothing.
            Assert.Equal(notLinked, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));
            Assert.Empty(externalLogins.GetExternalLogins(user.Key));
            // A name no account has gets the same answer.
            Assert.Equal(notLinked, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(
                Account("S-1-5-21-100-200-300-4302", "DOMAIN\\nobody.by.that.name"), Domain)));

            // Active Directory mode creates an account for a new person, but no second one under a name that is taken.
            await WithAccountPolicyAsync(settings => settings.BackOfficeUsersManagedBy = AccountSource.ActiveDirectory, async () =>
            {
                Assert.Equal(notLinked, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(
                    account with { Groups = ["DOMAIN\\Sso Editors"] }, Domain)));
                Assert.Equal(user.Key, users.GetByEmail("unlinked.user@example.invalid")!.Key);
                Assert.Equal(user.Key, users.GetByUsername("unlinked.user")!.Key);
                Assert.Empty(externalLogins.GetExternalLogins(user.Key));
            });

            // Once an administrator has linked the identity, the same sign-in opens the account.
            await LinkAsync(user.Key, sid, Domain);
            Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));
        });
    }

    [Fact]
    public async Task A_disabled_or_locked_out_account_is_refused_with_its_reason()
    {
        var created = await Site.CreateUserAsync("guarded.user", "guarded.user@example.invalid", "Guarded User");
        var account = Account("S-1-5-21-100-200-300-4401", "DOMAIN\\guarded.user");
        using var scope = Site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        async Task ChangeAsync(Action<IUser> change)
        {
            var user = (await users.GetAsync(created.Key))!;
            change(user);
            users.Save(user);
        }

        await ChangeAsync(user => user.IsApproved = false);
        Assert.Equal(ProvisioningResult.Unauthorized("The account guarded.user is disabled."),
            await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));

        await ChangeAsync(user =>
        {
            user.IsApproved = true;
            user.IsLockedOut = true;
            user.LastLockoutDate = DateTime.UtcNow;
        });
        Assert.Equal(ProvisioningResult.Unauthorized("The account guarded.user is locked out."),
            await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));

        // Neither refusal linked the identity to the account.
        Assert.Empty(scope.ServiceProvider.GetRequiredService<IExternalLoginWithKeyService>().GetExternalLogins(created.Key));

        // A lockout from long ago has run out, as it has for Umbraco's own sign-in.
        await ChangeAsync(user => user.LastLockoutDate = new DateTime(2001, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(account, Domain)));
    }

    [Fact]
    public async Task A_link_from_the_former_Windows_provider_opens_the_same_account_and_keeps_another_identity_out()
    {
        const string sid = "S-1-5-21-100-200-300-4501";
        const string stranger = "S-1-5-21-100-200-300-4502";
        using var scope = Site.Services.CreateScope();
        var externalLogins = scope.ServiceProvider.GetRequiredService<IExternalLoginWithKeyService>();

        // The directory has renamed the person since, so only the link the old provider stored finds the account.
        var renamed = await Site.CreateUserAsync("legacy.renamed", "legacy.renamed@example.invalid", "Legacy Renamed");
        await LinkAsync(renamed.Key, sid, LegacyWindowsLoginSchemes.BackOffice);
        Assert.Equal(ProvisioningResult.Ok, await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(sid, "DOMAIN\\new.name"), Domain)));
        var logins = externalLogins.GetExternalLogins(renamed.Key).ToArray();
        Assert.Equal([Domain, LegacyWindowsLoginSchemes.BackOffice], logins.Select(login => login.LoginProvider).Order(StringComparer.Ordinal));
        Assert.All(logins, login => Assert.Equal(sid, login.ProviderKey));

        // An account that still has only the old link belongs to that identity at the callback as well: its own
        // person passes, and someone else with the same address is not linked onto it.
        var kept = await Site.CreateUserAsync("legacy.kept", "legacy.kept@example.invalid", "Legacy Kept");
        await LinkAsync(kept.Key, sid + "1", LegacyWindowsLoginSchemes.BackOffice);
        Assert.Null(await ReceiveTicketAsync(scope.ServiceProvider, Domain,
            Account(sid + "1", "DOMAIN\\legacy.kept", "legacy.kept@example.invalid").ToClaims()));
        Assert.Contains("legacy.kept is linked to a different Windows identity", await ReceiveTicketAsync(scope.ServiceProvider, Domain,
            Account(stranger, "DOMAIN\\legacy.kept", "legacy.kept@example.invalid").ToClaims()));
        var refused = await Site.ProvisionAsync(p => p.ProvisionBackOfficeAsync(Account(stranger, "DOMAIN\\legacy.kept"), Domain));
        Assert.False(refused.Allowed);
        Assert.Contains("linked to a different Windows identity", refused.Reason);
        Assert.Equal([sid + "1"], externalLogins.GetExternalLogins(kept.Key).Select(login => login.ProviderKey));
    }

    [Fact]
    public async Task Linking_from_a_profile_refuses_an_identity_or_an_account_that_is_already_taken()
    {
        const string taken = "S-1-5-21-100-200-300-4601";
        const string free = "S-1-5-21-100-200-300-4602";
        var owner = await Site.CreateUserAsync("link.owner", "link.owner@example.invalid", "Link Owner");
        var other = await Site.CreateUserAsync("link.other", "link.other@example.invalid", "Link Other");
        var former = await Site.CreateUserAsync("link.former", "link.former@example.invalid", "Link Former");
        await LinkAsync(owner.Key, taken, Domain);
        await LinkAsync(former.Key, "S-1-5-21-100-200-300-4603", Domain);
        using var scope = Site.Services.CreateScope();
        var services = scope.ServiceProvider;
        Assert.Equal(UserOperationStatus.Success, await services.GetRequiredService<IUserService>().DeleteAsync(Constants.Security.SuperUserKey, former.Key));

        // The signed-in user is named by the id Umbraco's identity gives it, and is also found by its key.
        foreach (var id in new Func<IUser, string>[] { user => user.Id.ToString(CultureInfo.InvariantCulture), user => user.Key.ToString() })
        {
            Task<string?> LinkFromProfileAsync(IUser user, string sid) => ReceiveTicketAsync(services, Domain,
                Account(sid, "DOMAIN\\link.identity", "link.identity@example.invalid").ToClaims(), id(user));

            // The identity already belongs to another account.
            Assert.Equal("This Windows identity is already linked to another account.", await LinkFromProfileAsync(other, taken));
            // The account already belongs to another identity.
            Assert.Contains("link.owner is linked to a different Windows identity", await LinkFromProfileAsync(owner, free));
            // A retired account takes no identity.
            Assert.Equal("This account has been retired.", await LinkFromProfileAsync(former, free));
            // The identity an account already has, and a free identity for a free account, go on to Umbraco.
            Assert.Null(await LinkFromProfileAsync(owner, taken));
            Assert.Null(await LinkFromProfileAsync(other, free));
        }
    }

    [Fact]
    public async Task A_ticket_without_a_subject_is_refused_at_the_callback()
    {
        using var scope = Site.Services.CreateScope();
        foreach (var scheme in new[] { Domain, DomainMembers })
        {
            Assert.Equal("The identity server did not provide a valid account identifier.", await ReceiveTicketAsync(scope.ServiceProvider, scheme,
                [new Claim(ClaimTypes.Name, "No Subject"), new Claim(ClaimTypes.Email, "no.subject@example.test")]));
        }
    }

    [Fact]
    public async Task A_sign_in_that_would_get_a_retired_accounts_name_is_refused_before_an_account_is_made()
    {
        using var scope = Site.Services.CreateScope();
        var services = scope.ServiceProvider;
        var members = services.GetRequiredService<IMemberService>();
        var users = services.GetRequiredService<IUserService>();
        var logins = services.GetRequiredService<IExternalLoginWithKeyService>();
        const string unnamedSid = "S-1-5-21-100-200-300-4901";
        const string prefixedSid = "S-1-5-21-100-200-300-4902";
        const string reserved = "is reserved for retired accounts";

        await WithAccountPolicyAsync(settings =>
        {
            settings.BackOfficeUsersManagedBy = AccountSource.ActiveDirectory;
            settings.MembersManagedBy = AccountSource.ActiveDirectory;
        }, async () =>
        {
            // A server that sends a subject and groups, and no name of any kind. The account name falls back to the SID,
            // and a member named by a SID is a retired member: made now, it would be refused at every sign-in.
            Claim[] unnamed = [new(ClaimTypes.NameIdentifier, unnamedSid), new(ClaimTypes.Role, "Sso Members")];
            Assert.Contains(reserved, await ReceiveTicketAsync(services, DomainMembers, unnamed));
            Assert.Null(members.GetByUsername(unnamedSid));
            Assert.Null(members.GetByEmail(unnamedSid + "@localhost"));
            Assert.Empty(logins.Find(DomainMembers, unnamedSid));
            // Sent with a name, the same person gets a member.
            Assert.Null(await ReceiveTicketAsync(services, DomainMembers,
                [.. unnamed, new Claim(ClaimTypes.WindowsAccountName, "DOMAIN\\named.at.last")]));
            Assert.Equal([unnamedSid], logins.GetExternalLogins(members.GetByUsername("named.at.last")!.Key).Select(login => login.ProviderKey));

            // The prefix of an account retired without a SID is reserved the same way: for a member in its user name,
            // for a backoffice user in its address, which becomes the username.
            var prefixed = Account(prefixedSid, "DOMAIN\\retired-desk", "retired-desk@example.test");
            Assert.Contains(reserved, await ReceiveTicketAsync(services, DomainMembers, (prefixed with { Groups = ["Sso Members"] }).ToClaims()));
            Assert.Null(members.GetByEmail("retired-desk@example.test"));
            Assert.Contains(reserved, await ReceiveTicketAsync(services, Domain, (prefixed with { Groups = ["Sso Editors"] }).ToClaims()));
            Assert.Null(users.GetByEmail("retired-desk@example.test"));
            Assert.Empty(logins.Find(DomainMembers, prefixedSid));
            Assert.Empty(logins.Find(Domain, prefixedSid));
        });
    }

    [Fact]
    public async Task With_local_accounts_switched_off_only_a_domain_account_passes_the_callback()
    {
        using var scope = Site.Services.CreateScope();
        var configuration = scope.ServiceProvider.GetRequiredService<IConfiguration>();
        // An account of this machine, and one of a domain that cannot be this machine whatever the machine is called.
        var local = new SsoAccount("S-1-5-21-100-200-300-4701", Environment.MachineName + "\\local.user", "local.user", "Local User", null, null, null, false, []);
        var domain = Account("S-1-5-21-100-200-300-4702", Environment.MachineName + "-DOMAIN\\domain.user", "domain.user@example.test");
        Task<string?> SignInAsync(SsoAccount account) => ReceiveTicketAsync(scope.ServiceProvider, DomainMembers, account.ToClaims());

        // As configured, the site takes whoever its identity server signs in.
        Assert.Null(await SignInAsync(local));
        configuration["Directory:UseLocalAccounts"] = "false";
        try
        {
            Assert.Equal("A domain account is required.", await SignInAsync(local));
            // The synthetic address marks a local account whatever its account name looks like.
            Assert.Equal("A domain account is required.", await SignInAsync(domain with { Email = "S-1-5-21-100-200-300-4702@localhost" }));
            Assert.Null(await SignInAsync(domain));
        }
        finally
        {
            configuration["Directory:UseLocalAccounts"] = null;
        }
    }

    [Fact]
    public async Task Deleting_users_keeps_Umbracos_own_refusals()
    {
        var users = Site.Services.GetRequiredService<IUserService>();
        var linked = await Site.CreateUserAsync("refusal.linked", "refusal.linked@example.invalid", "Refusal Linked");
        var performer = await Site.CreateUserAsync("refusal.performer", "refusal.performer@example.invalid", "Refusal Performer");
        await LinkAsync(linked.Key, "S-1-5-21-100-200-300-4801", Domain);

        Assert.Equal(UserOperationStatus.MissingUser, await users.DeleteAsync(Guid.NewGuid(), linked.Key));
        Assert.Equal(UserOperationStatus.CannotDeleteSelf, await users.DeleteAsync(linked.Key, linked.Key));
        Assert.Equal(UserOperationStatus.UserNotFound,
            await users.DeleteAsync(performer.Key, new HashSet<Guid> { linked.Key, Guid.NewGuid() }));
        Assert.Equal(UserOperationStatus.CannotDelete,
            await users.DeleteAsync(performer.Key, new HashSet<Guid> { linked.Key, Constants.Security.SuperUserKey }));

        // A refused delete retires nobody, not even the users of the batch that could have been.
        var untouched = (await users.GetAsync(linked.Key))!;
        Assert.Equal("refusal.linked", untouched.Username);
        Assert.True(untouched.IsApproved);
        Assert.NotNull(await users.GetAsync(Constants.Security.SuperUserKey));
    }

    [Fact]
    public async Task A_batch_delete_retires_the_linked_users_and_deletes_the_rest()
    {
        const string sid = "S-1-5-21-100-200-300-4901";
        var users = Site.Services.GetRequiredService<IUserService>();
        var linked = await Site.CreateUserAsync("batch.linked", "batch.linked@example.invalid", "Batch Linked");
        var unused = await Site.CreateUserAsync("batch.unused", "batch.unused@example.invalid", "Batch Unused");
        await LinkAsync(linked.Key, sid, Domain);

        Assert.Equal(UserOperationStatus.Success,
            await users.DeleteAsync(Constants.Security.SuperUserKey, new HashSet<Guid> { linked.Key, unused.Key }));
        var retired = (await users.GetAsync(linked.Key))!;
        Assert.Equal(sid, retired.Username);
        Assert.False(retired.IsApproved);
        Assert.Null(await users.GetAsync(unused.Key));
    }

    [Fact]
    public async Task The_older_synchronous_delete_retires_a_linked_user_too()
    {
        const string sid = "S-1-5-21-100-200-300-4951";
        var users = Site.Services.GetRequiredService<IUserService>();
        var linked = await Site.CreateUserAsync("sync.linked", "sync.linked@example.invalid", "Sync Linked");
        await LinkAsync(linked.Key, sid, Domain);

        // The second argument asks for a permanent delete; without it Umbraco only disables the user.
        users.Delete((await users.GetAsync(linked.Key))!, true);

        var retired = await users.GetAsync(linked.Key);
        Assert.NotNull(retired);
        Assert.Equal(sid, retired.Username);
        Assert.Equal($"{sid}@{AccountRetirement.RetiredEmailDomain}", retired.Email);
        Assert.False(retired.IsApproved);
    }

    [Fact]
    public async Task A_linked_account_that_its_identity_cannot_name_retires_under_its_key()
    {
        const string taken = "S-1-5-21-100-200-300-5001";
        var users = Site.Services.GetRequiredService<IUserService>();
        // An external login that is no Windows SID, as an identity server of another kind issues.
        var plain = await Site.CreateUserAsync("retire.plain", "retire.plain@example.invalid", "Retire Plain");
        await LinkAsync(plain.Key, "subject-0d9f", Domain);
        // A SID that another account already carries as its username.
        await Site.CreateUserAsync(taken, "retire.earlier@example.invalid", "Retire Earlier");
        var later = await Site.CreateUserAsync("retire.later", "retire.later@example.invalid", "Retire Later");
        await LinkAsync(later.Key, taken, Domain);

        foreach (var user in new[] { plain, later })
        {
            Assert.Equal(UserOperationStatus.Success, await users.DeleteAsync(Constants.Security.SuperUserKey, user.Key));
            var retired = (await users.GetAsync(user.Key))!;
            var expected = AccountRetirement.RetiredUserNamePrefix + user.Key.ToString("N");
            Assert.Equal(expected, retired.Username);
            Assert.Equal($"{expected}@{AccountRetirement.RetiredEmailDomain}", retired.Email);
            Assert.True(AccountRetirement.IsRetired(retired.Username));
            Assert.False(retired.IsApproved);
        }
    }

    [Fact]
    public async Task A_member_who_never_signed_in_is_deleted()
    {
        var member = Site.CreateMember("unused.member", "unused.member@example.invalid", "Unused Member");
        using var scope = Site.Services.CreateScope();
        var editing = scope.ServiceProvider.GetRequiredService<IMemberEditingService>();

        Assert.True((await editing.DeleteAsync(member.Key, Constants.Security.SuperUserKey)).Success);
        Assert.Null(scope.ServiceProvider.GetRequiredService<IMemberService>().GetById(member.Key));
    }

    [Fact]
    public async Task With_retirement_switched_off_a_linked_account_is_deleted_as_Umbraco_deletes_it()
    {
        var user = await Site.CreateUserAsync("plain.delete", "plain.delete@example.invalid", "Plain Delete");
        await LinkAsync(user.Key, "S-1-5-21-100-200-300-5101", Domain);
        var member = Site.CreateMember("plain.delete.member", "plain.delete.member@example.invalid", "Plain Delete Member");
        await LinkAsync(member.Key, "S-1-5-21-100-200-300-5102", DomainMembers);
        using var scope = Site.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserService>();
        // The services read these two switches at every delete, from the monitor's current settings.
        var settings = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<AccountsSettings>>().CurrentValue;
        var original = (settings.RetireDeletedUsers, settings.RetireDeletedMembers);
        (settings.RetireDeletedUsers, settings.RetireDeletedMembers) = (false, false);
        try
        {
            Assert.Equal(UserOperationStatus.Success, await users.DeleteAsync(Constants.Security.SuperUserKey, user.Key));
            Assert.Null(await users.GetAsync(user.Key));

            var editing = scope.ServiceProvider.GetRequiredService<IMemberEditingService>();
            Assert.True((await editing.DeleteAsync(member.Key, Constants.Security.SuperUserKey)).Success);
            Assert.Null(scope.ServiceProvider.GetRequiredService<IMemberService>().GetById(member.Key));
        }
        finally
        {
            (settings.RetireDeletedUsers, settings.RetireDeletedMembers) = original;
        }
    }
}
