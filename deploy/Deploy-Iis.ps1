# Run on the IIS host using Windows PowerShell 5.1 and a dedicated deployment identity.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,79}$')][string]$SiteName,
    [Parameter(Mandatory)][string]$ReleasesDirectory,
    [Parameter(Mandatory)][string]$DataDirectory,
    [Parameter(Mandatory)][string]$HealthUrl,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+-[0-9]+$')][string]$DeploymentId
)
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Test-Package.ps1') -PackageDirectory $PackageDirectory -ExpectedCommit $ExpectedCommit
function AbsoluteDirectory([string]$value) {
    if (-not [IO.Path]::IsPathRooted($value) -or $value.StartsWith('\\') -or $value -notmatch '^[a-zA-Z]:[\\/]') { throw 'Deployment directories must be absolute paths on a local drive.' }
    $resolved = [IO.Path]::GetFullPath($value).TrimEnd('\','/')
    if ($resolved -eq [IO.Path]::GetPathRoot($resolved).TrimEnd('\','/')) { throw 'A drive root cannot be a deployment directory.' }
    return $resolved
}
function Inside([string]$parent, [string]$child) { return $parent.Equals($child, [StringComparison]::OrdinalIgnoreCase) -or $child.StartsWith($parent + '\', [StringComparison]::OrdinalIgnoreCase) }
$releases = AbsoluteDirectory $ReleasesDirectory
$data = AbsoluteDirectory $DataDirectory
if ((Inside $releases $data) -or (Inside $data $releases)) { throw 'Release and data directories must be separate.' }
$health = [uri]$HealthUrl
if (-not $health.IsAbsoluteUri -or $health.Scheme -ne 'https' -or $health.AbsolutePath -ne '/healthz' -or $health.Query -or $health.UserInfo -or $health.Fragment) { throw 'HealthUrl must be an HTTPS /healthz URL without credentials or query parameters.' }
if (-not (Test-Path -LiteralPath $data -PathType Container)) { throw 'Provision the permanent data directory before deploying.' }
Import-Module WebAdministration
$sitePath = "IIS:\Sites\$SiteName"
$site = Get-Item -LiteralPath $sitePath
$pool = $site.applicationPool
if ([string]::IsNullOrWhiteSpace($pool) -or @(Get-Website | Where-Object { $_.applicationPool -eq $pool }).Count -ne 1) { throw 'Bifrost must use a dedicated application pool.' }
$poolState = (Get-WebAppPoolState -Name $pool).Value
if ($poolState -ne 'Started') { throw 'Start and provision the Bifrost application pool before deploying.' }
$previous = [string]$site.physicalPath
$destination = AbsoluteDirectory (Join-Path $releases ($DeploymentId + '-' + $ExpectedCommit.Substring(0,12)))
if (-not (Inside $releases $destination) -or $destination -eq $releases) { throw 'Release path escaped the configured releases directory.' }
if (Test-Path -LiteralPath $destination) { throw 'Release directory already exists; rerun with a new deployment attempt.' }
New-Item -ItemType Directory -Path $destination | Out-Null
Expand-Archive -LiteralPath (Join-Path $PackageDirectory 'bifrost.zip') -DestinationPath $destination
function Wait-Stopped {
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ((Get-WebAppPoolState -Name $pool).Value -eq 'Stopped') { return }
        Start-Sleep -Seconds 1
    }
    throw 'Application pool did not stop in time.'
}
try {
    Stop-WebAppPool -Name $pool
    Wait-Stopped
    Set-ItemProperty -LiteralPath $sitePath -Name physicalPath -Value $destination
    Start-WebAppPool -Name $pool
    $healthy = $false
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        try {
            $response = Invoke-RestMethod -Uri $health -TimeoutSec 10
            if ($response.status -eq 'healthy' -and $response.version -eq "1.0.0+$ExpectedCommit") { $healthy = $true; break }
        } catch { }
        Start-Sleep -Seconds 5
    }
    if (-not $healthy) { throw 'The new release did not pass its health/version check.' }
    Write-Output "Deployed $ExpectedCommit to $SiteName. Previous application: $previous"
} catch {
    $deploymentFailure = $_
    try {
        if ((Get-WebAppPoolState -Name $pool).Value -ne 'Stopped') { Stop-WebAppPool -Name $pool; Wait-Stopped }
        Set-ItemProperty -LiteralPath $sitePath -Name physicalPath -Value $previous
        Start-WebAppPool -Name $pool
        Write-Warning 'Restored the previous application path. Persistent data was not modified by deployment.'
    } catch { throw "Deployment failed and automatic rollback failed. Inspect IIS and restore the previous path: $previous" }
    throw $deploymentFailure
}
