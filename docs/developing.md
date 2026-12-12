# Developing

Requires the .NET 10 SDK (`global.json`) and a NuGet feed containing the pinned IdentityServer dependency. To co-edit the sibling IdentityServer checkout, set `UseIdentityServerSource` to `true` in an untracked `Directory.Build.user.props`. Release builds use the pinned package. The Windows sign-in test requires Windows.

```powershell
dotnet build -c Release
dotnet test --project tests/IdentityServer.Sso.Tests -c Release
dotnet test --project tests/IdentityServer.Sso.Tests -c Release -p:UmbracoVersion=18.0.0
dotnet pack src/AurorisNet.Umbraco.IdentityServer.SSO.csproj -c Release -o artifacts/packages
```

The embedded server needs the custom client validation handlers in IdentityServer 1.4.2-rc.1. To test the packages before publication, run these commands in a fresh PowerShell session with `AurorisNet.IdentityServer` checked out beside this repository. Use a fresh cache whenever you rebuild a package at the same version.

```powershell
./scripts/Stage-Dependencies.ps1
$env:RestoreAdditionalProjectSources = (Resolve-Path artifacts/dependencies).Path
$env:NUGET_PACKAGES = Join-Path $PWD "artifacts/cache-$([guid]::NewGuid())"
dotnet test --project tests/IdentityServer.Sso.Tests -c Release -p:UseIdentityServerSource=false
```

CI uses the feed in `AURORIS_DEPENDENCY_SOURCE` when configured. Otherwise it stages test packages from the IdentityServer revision pinned in `ci.yml`. Publish the upstream packages before releasing SSO.

MSBuild properties include `UseIdentityServerSource` (default `false`) and `IdentityServerRoot` (default `../AurorisNet.IdentityServer`).

Umbraco API touchpoints to check if a new release fails tests: `AddBackOfficeExternalLogins`, `AddMemberExternalLogins`, `BackOfficeLoginController`, `IPackageManifestReader`, `IUserService`, `IMemberEditingService`, Umbraco OpenIddict server events, `UmbracoPipelineFilter`, and `AurorisNet.IdentityServer` client validation handlers.

## Releases

See the shared [release guide](https://github.com/auroris/AurorisNet.Build/blob/main/docs/releasing.md).
