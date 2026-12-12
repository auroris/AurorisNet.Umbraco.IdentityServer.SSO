# Build the embedded server and its directory dependency from the sibling checkout
# for package-based tests before a release.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$feed = New-Item -ItemType Directory -Force -Path (Join-Path $root 'artifacts/dependencies')
$versions = [xml](Get-Content -Raw -LiteralPath (Join-Path $root 'Directory.Packages.props'))
$version = $versions.SelectSingleNode("//PackageVersion[@Include='AurorisNet.IdentityServer']").Version
if (!$version) { throw 'Missing IdentityServer package version.' }

Push-Location (Join-Path $root '../AurorisNet.IdentityServer')
try {
    foreach ($project in 'ActiveDirectory', 'IdentityServer.Core', 'IdentityServer.Directory') {
        dotnet pack "$project/$project.csproj" -c Release -o $feed.FullName "-p:Version=$version" --nologo
        if ($LASTEXITCODE) { throw "Packing $project failed." }
    }
} finally { Pop-Location }
