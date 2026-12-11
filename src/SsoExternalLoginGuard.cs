using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Umbraco.Cms.Core.Models;
using Umbraco.Cms.Core.Security;
using Umbraco.Cms.Core.Services;

namespace IdentityServer.Sso;

/// <summary>
/// Prevents an incoming external login from auto-linking by email or username onto an existing
/// Umbraco backoffice user or member that already belongs to a different <c>ProviderKey</c> (SID)
/// or that has been retired (<see cref="AccountRetirement.IsRetired"/>).
/// </summary>
internal static class SsoExternalLoginGuard
{
    private const string RetiredMessage = "This account has been retired.";

    internal static HashSet<string> GetKnownSchemes(IServiceProvider services, string? currentScheme = null)
    {
        var schemes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            LegacyWindowsLoginSchemes.BackOffice,
            LegacyWindowsLoginSchemes.Member,
        };
        if (!string.IsNullOrWhiteSpace(currentScheme))
            schemes.Add(currentScheme);

        if (services.GetService<SsoProviderCatalog>() is { } catalog)
        {
            foreach (var provider in catalog.All)
            {
                schemes.Add(provider.BackOfficeScheme);
                schemes.Add(provider.MemberScheme);
            }
        }
        return schemes;
    }

    internal static bool IsGuardedScheme(IServiceProvider services, string? scheme) =>
        !string.IsNullOrWhiteSpace(scheme) && GetKnownSchemes(services).Contains(scheme);

    private static bool LinkByName(IServiceProvider services) =>
        services.GetService<Microsoft.Extensions.Options.IOptions<AccountsSettings>>()?.Value.LinkByUserNameOnFirstSignIn ?? true;

    internal static async Task<string?> GetRefusalReasonAsync(
        IServiceProvider services,
        string scheme,
        string? providerKey,
        ClaimsPrincipal? principal,
        string? manualLinkUserId = null)
    {
        if (string.IsNullOrWhiteSpace(providerKey))
            return "The identity server did not provide a valid account identifier.";

        var isBackOffice = SsoRefusal.IsBackOfficeScheme(scheme);
        var knownSchemes = GetKnownSchemes(services, scheme);
        var externalLogins = services.GetRequiredService<IExternalLoginWithKeyService>();

        // 1. Refuse if the incoming SID itself names or is linked to a retired account.
        if (await FindAccountByUsernameAsync(services, isBackOffice, providerKey) is { } retiredByName
            && AccountRetirement.IsRetired(retiredByName.UserName))
        {
            return RetiredMessage;
        }

        foreach (var knownScheme in knownSchemes)
        {
            foreach (var login in externalLogins.Find(knownScheme, providerKey))
            {
                if (Guid.TryParse(login.UserId, out var linkedKey)
                    && await FindAccountByKeyAsync(services, isBackOffice, linkedKey) is { } linkedAccount
                    && AccountRetirement.IsRetired(linkedAccount.UserName))
                {
                    return RetiredMessage;
                }
            }
        }

        // 2. Check if (scheme, providerKey) is already linked directly to an account.
        var existingDirect = await FindAccountByLoginAsync(services, externalLogins, isBackOffice, scheme, providerKey);
        if (existingDirect is var (directKey, directUserName))
        {
            if (AccountRetirement.IsRetired(directUserName))
                return RetiredMessage;
            if (await HasConflictingProviderKeyAsync(services, externalLogins, isBackOffice, directKey, knownSchemes, providerKey))
                return ConflictMessage(directUserName);

            if (!string.IsNullOrWhiteSpace(manualLinkUserId)
                && await FindIdentityAccountByIdAsync(services, isBackOffice, manualLinkUserId) is { } manualTarget
                && manualTarget.Key != directKey)
            {
                return "This Windows identity is already linked to another account.";
            }

            return null;
        }

        // 3. Manual profile linking (XsrfId set in AuthenticationProperties): ensure the target account has no conflicting SID.
        if (!string.IsNullOrWhiteSpace(manualLinkUserId))
        {
            if (await FindIdentityAccountByIdAsync(services, isBackOffice, manualLinkUserId) is var (targetKey, targetUserName))
            {
                if (AccountRetirement.IsRetired(targetUserName))
                    return RetiredMessage;
                if (await HasConflictingProviderKeyAsync(services, externalLogins, isBackOffice, targetKey, knownSchemes, providerKey))
                    return ConflictMessage(targetUserName);
            }
            return null;
        }

        // 4. Unlinked (scheme, providerKey): check any existing account that Umbraco could auto-link by email or username.
        const string unlinked = "This account must be linked to its Windows identity by an administrator.";
        var email = principal?.FindFirst(ClaimTypes.Email)?.Value ?? principal?.FindFirst("email")?.Value;
        if (!string.IsNullOrWhiteSpace(email))
        {
            foreach (var (candidateKey, candidateUserName) in await FindCandidateAccountsByEmailAsync(services, isBackOffice, email.Trim()))
            {
                if (AccountRetirement.IsRetired(candidateUserName))
                    return RetiredMessage;
                if (await HasConflictingProviderKeyAsync(services, externalLogins, isBackOffice, candidateKey, knownSchemes, providerKey))
                    return ConflictMessage(candidateUserName);
                if (!LinkByName(services)) return unlinked;
            }
        }

        if (!LinkByName(services) && principal is not null && principal.HasClaim(c => c.Type is ClaimTypes.NameIdentifier or "sub"))
        {
            foreach (var name in SsoAccount.FromPrincipal(principal).UserNameCandidates)
                if (await FindAccountByUsernameAsync(services, isBackOffice, name) is not null)
                    return unlinked;
        }
        return null;
    }

    internal static bool AllowAutoLinkedAccount(
        IServiceProvider services,
        Guid accountKey,
        string? accountUserName,
        ExternalLoginInfo loginInfo,
        bool creating = false)
    {
        if (AccountRetirement.IsRetired(accountUserName))
            return false;

        var knownSchemes = GetKnownSchemes(services, loginInfo.LoginProvider);
        var externalLogins = services.GetRequiredService<IExternalLoginWithKeyService>();
        var logins = externalLogins.GetExternalLogins(accountKey).ToArray();
        if (!LinkByName(services) && !creating
            && !logins.Any(login => string.Equals(login.LoginProvider, loginInfo.LoginProvider, StringComparison.OrdinalIgnoreCase)
                && string.Equals(login.ProviderKey, loginInfo.ProviderKey, StringComparison.OrdinalIgnoreCase)))
            return false;
        return !logins.Any(login =>
            knownSchemes.Contains(login.LoginProvider)
            && !string.Equals(login.ProviderKey, loginInfo.ProviderKey, StringComparison.OrdinalIgnoreCase));
    }

    private static string ConflictMessage(string? userName) =>
        $"The account {userName} is linked to a different Windows identity. Ask an administrator to retire that account and create a new one.";

    private static async Task<bool> HasConflictingProviderKeyAsync(
        IServiceProvider services,
        IExternalLoginWithKeyService externalLogins,
        bool isBackOffice,
        Guid accountKey,
        HashSet<string> knownSchemes,
        string incomingProviderKey)
    {
        if (externalLogins.GetExternalLogins(accountKey).Any(login =>
                knownSchemes.Contains(login.LoginProvider)
                && !string.Equals(login.ProviderKey, incomingProviderKey, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (isBackOffice)
        {
            var userManager = services.GetService<IBackOfficeUserManager>();
            if (userManager is not null && await FindBackOfficeIdentityUserAsync(services, userManager, accountKey) is { } identityUser)
            {
                var logins = await userManager.GetLoginsAsync(identityUser);
                if (logins.Any(login => knownSchemes.Contains(login.LoginProvider)
                        && !string.Equals(login.ProviderKey, incomingProviderKey, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }
        else
        {
            var memberManager = services.GetService<IMemberManager>();
            if (memberManager is not null && await FindMemberIdentityUserAsync(services, memberManager, accountKey) is { } identityMember)
            {
                var logins = await memberManager.GetLoginsAsync(identityMember);
                if (logins.Any(login => knownSchemes.Contains(login.LoginProvider)
                        && !string.Equals(login.ProviderKey, incomingProviderKey, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static async Task<(Guid Key, string? UserName)?> FindAccountByLoginAsync(
        IServiceProvider services,
        IExternalLoginWithKeyService externalLogins,
        bool isBackOffice,
        string scheme,
        string providerKey)
    {
        foreach (var login in externalLogins.Find(scheme, providerKey))
        {
            if (Guid.TryParse(login.UserId, out var key)
                && await FindAccountByKeyAsync(services, isBackOffice, key) is { } found)
            {
                return found;
            }
        }

        if (isBackOffice)
        {
            if (services.GetService<IBackOfficeUserManager>() is { } userManager
                && await userManager.FindByLoginAsync(scheme, providerKey) is { } user)
            {
                return (user.Key, user.UserName);
            }
        }
        else
        {
            if (services.GetService<IMemberManager>() is { } memberManager
                && await memberManager.FindByLoginAsync(scheme, providerKey) is { } member)
            {
                return (member.Key, member.UserName);
            }
        }

        return null;
    }

    private static async Task<(Guid Key, string? UserName)?> FindAccountByKeyAsync(IServiceProvider services, bool isBackOffice, Guid key)
    {
        if (isBackOffice)
        {
            if (await services.GetRequiredService<IUserService>().GetAsync(key) is { } user)
                return (user.Key, user.Username);
            if (services.GetService<IBackOfficeUserManager>() is { } userManager
                && await FindBackOfficeIdentityUserAsync(services, userManager, key) is { } identityUser)
                return (identityUser.Key, identityUser.UserName);
            return null;
        }

        var entityService = services.GetRequiredService<IEntityService>();
        var id = entityService.GetId(key, UmbracoObjectTypes.Member);
        if (id.Success && services.GetRequiredService<IMemberService>().GetById(id.Result) is { } member)
            return (member.Key, member.Username);

        if (services.GetService<IMemberManager>() is { } memberManager
            && await FindMemberIdentityUserAsync(services, memberManager, key) is { } identityMember)
            return (identityMember.Key, identityMember.UserName);

        return null;
    }

    private static async Task<(Guid Key, string? UserName)?> FindAccountByUsernameAsync(IServiceProvider services, bool isBackOffice, string username)
    {
        if (isBackOffice)
        {
            if (services.GetRequiredService<IUserService>().GetByUsername(username) is { } user)
                return (user.Key, user.Username);
            if (services.GetService<IBackOfficeUserManager>() is { } userManager
                && await userManager.FindByNameAsync(username) is { } identityUser)
                return (identityUser.Key, identityUser.UserName);
            return null;
        }

        if (services.GetRequiredService<IMemberService>().GetByUsername(username) is { } member)
            return (member.Key, member.Username);
        if (services.GetService<IMemberManager>() is { } memberManager
            && await memberManager.FindByNameAsync(username) is { } identityMember)
            return (identityMember.Key, identityMember.UserName);
        return null;
    }

    private static async Task<(Guid Key, string? UserName)?> FindIdentityAccountByIdAsync(IServiceProvider services, bool isBackOffice, string userId)
    {
        if (isBackOffice)
        {
            if (services.GetService<IBackOfficeUserManager>() is { } userManager
                && await userManager.FindByIdAsync(userId) is { } user)
                return (user.Key, user.UserName);
        }
        else
        {
            if (services.GetService<IMemberManager>() is { } memberManager
                && await memberManager.FindByIdAsync(userId) is { } member)
                return (member.Key, member.UserName);
        }

        return Guid.TryParse(userId, out var key) ? await FindAccountByKeyAsync(services, isBackOffice, key) : null;
    }

    private static async Task<IReadOnlyList<(Guid Key, string? UserName)>> FindCandidateAccountsByEmailAsync(
        IServiceProvider services,
        bool isBackOffice,
        string email)
    {
        var results = new Dictionary<Guid, string?>(capacity: 2);
        if (isBackOffice)
        {
            var userService = services.GetRequiredService<IUserService>();
            if (userService.GetByEmail(email) is { } byEmail)
                results[byEmail.Key] = byEmail.Username;
            if (userService.GetByUsername(email) is { } byUserName)
                results[byUserName.Key] = byUserName.Username;
            if (services.GetService<IBackOfficeUserManager>() is { } userManager)
            {
                if (await userManager.FindByEmailAsync(email) is { } identityByEmail)
                    results[identityByEmail.Key] = identityByEmail.UserName;
                if (await userManager.FindByNameAsync(email) is { } identityByName)
                    results[identityByName.Key] = identityByName.UserName;
            }
        }
        else
        {
            var memberService = services.GetRequiredService<IMemberService>();
            if (memberService.GetByEmail(email) is { } byEmail)
                results[byEmail.Key] = byEmail.Username;
            if (memberService.GetByUsername(email) is { } byUserName)
                results[byUserName.Key] = byUserName.Username;
            if (services.GetService<IMemberManager>() is { } memberManager)
            {
                if (await memberManager.FindByEmailAsync(email) is { } identityByEmail)
                    results[identityByEmail.Key] = identityByEmail.UserName;
                if (await memberManager.FindByNameAsync(email) is { } identityByName)
                    results[identityByName.Key] = identityByName.UserName;
            }
        }

        return results.Select(pair => (pair.Key, pair.Value)).ToList();
    }

    private static async Task<BackOfficeIdentityUser?> FindBackOfficeIdentityUserAsync(
        IServiceProvider services,
        IBackOfficeUserManager userManager,
        Guid key)
    {
        if (await userManager.FindByIdAsync(key.ToString()) is { } byKey)
            return byKey;
        var userService = services.GetService<IUserService>();
        if (userService is not null && await userService.GetAsync(key) is { } user)
        {
            if (await userManager.FindByIdAsync(user.Id.ToString(CultureInfo.InvariantCulture)) is { } byId)
                return byId;
        }
        return null;
    }

    private static async Task<MemberIdentityUser?> FindMemberIdentityUserAsync(
        IServiceProvider services,
        IMemberManager memberManager,
        Guid key)
    {
        if (await memberManager.FindByIdAsync(key.ToString()) is { } byKey)
            return byKey;
        var entityService = services.GetService<IEntityService>();
        if (entityService is not null)
        {
            var id = entityService.GetId(key, UmbracoObjectTypes.Member);
            if (id.Success && await memberManager.FindByIdAsync(id.Result.ToString()) is { } byId)
                return byId;
        }
        return null;
    }
}

/// <summary>
/// Dynamic interface decorator for Umbraco's backoffice and member sign-in managers that refuses
/// conflicting external-login auto-links before Umbraco's <c>AutoLinkAndSignInExternalAccount</c>
/// can overwrite or attach a second person's SID to an existing account.
/// </summary>
/// <typeparam name="TManager">The sign-in manager interface (<c>IBackOfficeSignInManager</c> or <c>IMemberSignInManager</c>).</typeparam>
[EditorBrowsable(EditorBrowsableState.Never)]
public class SsoSignInManagerGuardProxy<TManager> : DispatchProxy where TManager : class
{
    private TManager? inner;
    private IServiceProvider? services;
    private ILogger? logger;

    internal static TManager Create(TManager inner, IServiceProvider services, ILogger logger)
    {
        var proxy = Create<TManager, SsoSignInManagerGuardProxy<TManager>>() as SsoSignInManagerGuardProxy<TManager>
            ?? throw new InvalidOperationException($"Could not create sign-in guard proxy for {typeof(TManager).Name}.");
        proxy.inner = inner;
        proxy.services = services;
        proxy.logger = logger;
        return (TManager)(object)proxy;
    }

    /// <inheritdoc />
    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        ArgumentNullException.ThrowIfNull(targetMethod);
        if (targetMethod.Name == "ExternalLoginSignInAsync"
            && targetMethod.ReturnType == typeof(Task<SignInResult>))
        {
            if (args is [ExternalLoginInfo loginInfo, ..])
                return GuardExternalLoginInfoAsync(targetMethod, args, loginInfo);
            if (args is [string loginProvider, string providerKey, ..])
                return GuardProviderKeyAsync(targetMethod, args, loginProvider, providerKey);
        }

        return InvokeInner(targetMethod, args);
    }

    private async Task<SignInResult> GuardExternalLoginInfoAsync(MethodInfo targetMethod, object?[] args, ExternalLoginInfo loginInfo)
    {
        if (services is not null && SsoExternalLoginGuard.IsGuardedScheme(services, loginInfo.LoginProvider))
        {
            var refusal = await SsoExternalLoginGuard.GetRefusalReasonAsync(
                services, loginInfo.LoginProvider, loginInfo.ProviderKey, loginInfo.Principal);
            if (refusal is not null)
            {
                logger?.LogWarning("External sign-in via {Scheme} refused: {Reason}", loginInfo.LoginProvider, refusal);
                return SignInResult.NotAllowed;
            }
        }

        return await ((Task<SignInResult>)InvokeInner(targetMethod, args)!).ConfigureAwait(false);
    }

    private async Task<SignInResult> GuardProviderKeyAsync(MethodInfo targetMethod, object?[] args, string loginProvider, string providerKey)
    {
        if (services is not null && SsoExternalLoginGuard.IsGuardedScheme(services, loginProvider))
        {
            var refusal = await SsoExternalLoginGuard.GetRefusalReasonAsync(
                services, loginProvider, providerKey, principal: null);
            if (refusal is not null)
            {
                logger?.LogWarning("External sign-in via {Scheme} refused: {Reason}", loginProvider, refusal);
                return SignInResult.NotAllowed;
            }
        }

        return await ((Task<SignInResult>)InvokeInner(targetMethod, args)!).ConfigureAwait(false);
    }

    private object? InvokeInner(MethodInfo targetMethod, object?[]? args)
    {
        try
        {
            return targetMethod.Invoke(inner, args);
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }
}
