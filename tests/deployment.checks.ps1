$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Join-Path ([IO.Path]::GetTempPath()) ('bifrost-deploy-check-' + [guid]::NewGuid().ToString('N'))
$commit = '1234567890abcdef1234567890abcdef12345678'
$source = Join-Path $root 'source'
$package = Join-Path $root 'package'
$data = Join-Path $root 'data'
$releases = Join-Path $root 'releases'
New-Item -ItemType Directory -Path $source,$package,$data,$releases | Out-Null
Set-Content -LiteralPath (Join-Path $source 'Bifrost.dll') -Value 'test fixture, not an assembly'
Set-Content -LiteralPath (Join-Path $source 'web.config') -Value '<configuration />'
Set-Content -LiteralPath (Join-Path $source 'appsettings.json') -Value '{}'
Set-Content -LiteralPath (Join-Path $data 'evidence-sentinel.txt') -Value 'must survive deployment'
$script:checks = 0
function Check([bool]$condition, [string]$name) { if (-not $condition) { throw "FAILED: $name" }; $script:checks++; Write-Output "PASS $name" }
function Throws([scriptblock]$action, [string]$name) { $failed = $false; try { & $action | Out-Null } catch { $failed = $true }; Check $failed $name }
function Build-Package([string]$archiveName = 'bifrost.zip') {
    $archive = Join-Path $package $archiveName
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
    [IO.Compression.ZipFile]::CreateFromDirectory($source, $archive)
    @{application='Bifrost';commit=$commit;sha256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $package 'manifest.json') -Encoding UTF8
}
Build-Package
$testPackage = Join-Path $PSScriptRoot '../deploy/Test-Package.ps1'
& $testPackage -PackageDirectory $package -ExpectedCommit $commit
Check $true 'a clean IIS package passes identity, checksum and content checks'
Throws { & $testPackage -PackageDirectory $package -ExpectedCommit ('0' * 40) } 'a package cannot be substituted for a different commit'
Add-Content -LiteralPath (Join-Path $package 'bifrost.zip') -Value 'corruption'
Throws { & $testPackage -PackageDirectory $package -ExpectedCommit $commit } 'a corrupted package fails verification'
foreach ($file in '.env','appsettings.Production.json','evidence.db','certificate.pfx','iis.settings.json','ip-blocklist.txt','managed-ip-blocklist.json') {
    Set-Content -LiteralPath (Join-Path $source $file) -Value 'fixture'
    Build-Package
    Throws { & $testPackage -PackageDirectory $package -ExpectedCommit $commit } "server file $file cannot be deployed from an artifact"
    Remove-Item -LiteralPath (Join-Path $source $file)
}
Set-Content -LiteralPath (Join-Path $source 'appsettings.json') -Value '{"Adlumin":{"ApiKey":"test-placeholder"}}'
Build-Package
Throws { & $testPackage -PackageDirectory $package -ExpectedCommit $commit } 'credentials embedded in published defaults are rejected'
Set-Content -LiteralPath (Join-Path $source 'appsettings.json') -Value '{}'
Build-Package
$zip = [IO.Compression.ZipFile]::Open((Join-Path $package 'bifrost.zip'), [IO.Compression.ZipArchiveMode]::Update)
try { $null = $zip.CreateEntry('../escape.txt') } finally { $zip.Dispose() }
$manifestPath = Join-Path $package 'manifest.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$manifest.sha256 = (Get-FileHash -LiteralPath (Join-Path $package 'bifrost.zip') -Algorithm SHA256).Hash
$manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Throws { & $testPackage -PackageDirectory $package -ExpectedCommit $commit } 'archive paths cannot escape the release directory'
Build-Package

# Package a fixture application with the real publisher to verify a self-contained server bundle.
& {
    function dotnet {
        if ($args[0] -ne 'publish') { throw 'Unexpected dotnet invocation' }
        $destination = [string]$args[([array]::IndexOf($args, '-o') + 1)]
        Copy-Item -LiteralPath (Join-Path $source 'Bifrost.dll'),(Join-Path $source 'web.config'),(Join-Path $source 'appsettings.json') -Destination $destination
        $global:LASTEXITCODE = 0
    }
    $published = Join-Path $root 'published-fixture'
    & (Join-Path $PSScriptRoot '../deploy/Publish-Package.ps1') -Commit $commit -OutputDirectory $published
    $bundle = Join-Path $published 'bundle'
    $required = @('bifrost.zip','manifest.json','Install-Bifrost.ps1','Grant-BifrostAdPermissions.ps1','Deploy-Iis.ps1','Test-Package.ps1','iis.settings.example.json','INSTALL.txt')
    Check (@($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $bundle $_)) }).Count -eq 0) 'published bundle includes all installer dependencies and instructions'
    & (Join-Path $bundle 'Test-Package.ps1') -PackageDirectory $bundle -ExpectedCommit $commit
    Check $true 'copied package validator runs independently of the repository'
}

# Fake IIS commands exercise filesystem installation, restart and rollback without touching IIS.
$global:BifrostTest_site = [pscustomobject]@{applicationPool='Bifrost';physicalPath=(Join-Path $root 'previous')}
$global:BifrostTest_poolState = 'Started'
$global:BifrostTest_failHealth = $false
function Import-Module { param($Name) if ($Name -ne 'WebAdministration') { throw 'Unexpected module' } }
function Get-Item { param($LiteralPath) if ($LiteralPath -eq 'IIS:\Sites\Bifrost') { return $global:BifrostTest_site }; Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath }
function Get-Website { return $global:BifrostTest_site }
function Get-WebAppPoolState { param($Name) return [pscustomobject]@{Value=$global:BifrostTest_poolState} }
function Stop-WebAppPool { param($Name) $global:BifrostTest_poolState='Stopped' }
function Start-WebAppPool { param($Name) $global:BifrostTest_poolState='Started' }
function Set-ItemProperty { param($LiteralPath,$Name,$Value) if ($LiteralPath -ne 'IIS:\Sites\Bifrost' -or $Name -ne 'physicalPath') { throw 'Unexpected IIS mutation' }; $global:BifrostTest_site.physicalPath=$Value }
function Invoke-RestMethod { param($Uri,$TimeoutSec) if ($global:BifrostTest_failHealth) { return @{status='healthy';version='old-build'} }; return @{status='healthy';version="1.0.0+$commit"} }
function Start-Sleep { param($Seconds) }
$deploy = Join-Path $PSScriptRoot '../deploy/Deploy-Iis.ps1'
$arguments = @{PackageDirectory=$package;ExpectedCommit=$commit;SiteName='Bifrost';ReleasesDirectory=$releases;DataDirectory=$data;HealthUrl='https://bifrost.example.org/healthz';DeploymentId='1-1'}
& $deploy @arguments
$installed = $global:BifrostTest_site.physicalPath
Check ((Test-Path -LiteralPath (Join-Path $installed 'Bifrost.dll')) -and $global:BifrostTest_poolState -eq 'Started') 'successful deployment switches IIS to the verified release and restarts its pool'
Check ((Get-Content -LiteralPath (Join-Path $data 'evidence-sentinel.txt')).Trim() -eq 'must survive deployment') 'deployment preserves permanent evidence data'
$arguments.DeploymentId='1-2'; $global:BifrostTest_failHealth=$true
Throws { & $deploy @arguments } 'a failed or wrong-version health check fails deployment'
Check ($global:BifrostTest_site.physicalPath -eq $installed -and $global:BifrostTest_poolState -eq 'Started') 'failed deployment restores the previous application path and running pool'
$arguments.DeploymentId='1-3'; $global:BifrostTest_failHealth=$false; $arguments.DataDirectory=$releases
Throws { & $deploy @arguments } 'overlapping data and releases directories are rejected before deployment'
$arguments.DataDirectory=$data; $arguments.HealthUrl='http://bifrost.example.org/healthz'
Throws { & $deploy @arguments } 'deployment health checks require HTTPS'
Write-Output "$script:checks deployment checks passed."
