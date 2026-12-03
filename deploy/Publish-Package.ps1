[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Use a new output directory for each package.' }
$publish = Join-Path $output 'publish'
$bundle = Join-Path $output 'bundle'
New-Item -ItemType Directory -Path $publish,$bundle | Out-Null
dotnet publish (Join-Path $PSScriptRoot '../src/Bifrost/Bifrost.csproj') -c Release -o $publish --no-restore "-p:InformationalVersion=1.0.0+$Commit" -p:IncludeSourceRevisionInInformationalVersion=false
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed.' }
$archive = Join-Path $bundle 'bifrost.zip'
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($publish, $archive)
@{
    application = 'Bifrost'
    commit = $Commit
    createdUtc = [DateTimeOffset]::UtcNow.ToString('O')
    sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $bundle 'manifest.json') -Encoding UTF8
& (Join-Path $PSScriptRoot 'Test-Package.ps1') -PackageDirectory $bundle -ExpectedCommit $Commit
foreach ($script in 'Install-Bifrost.ps1','Grant-BifrostAdPermissions.ps1','Deploy-Iis.ps1','Test-Package.ps1','iis.settings.example.json','INSTALL.txt') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination $bundle
}
