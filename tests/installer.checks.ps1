# Run without elevation; IIS commands below are simulated and no server settings change.
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '../deploy/Install-Bifrost.ps1'
$tokens = $null; $parseErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Installer does not parse in Windows PowerShell 5.1.' }
. $installer
$script:checks = 0
function Check([bool]$ok, [string]$name) { if (-not $ok) { throw "FAILED: $name" }; $script:checks++; Write-Output "PASS $name" }
function Throws([scriptblock]$body, [string]$name) { $failed=$false; try { & $body | Out-Null } catch { $failed=$true }; Check $failed $name }
$root = Join-Path ([IO.Path]::GetTempPath()) ('bifrost-installer-check-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($root)
Check ((Resolve-BifrostRoot ($root + '\releases\..\install')) -eq ($root + '\install')) 'installation paths normalize before filesystem changes'
foreach ($path in @('C:\','C:relative','\\server\share','C:\OneDrive - Example\Bifrost','C:\Bifrost.','C:\Bifrost:stream','C:\Bifrost\*')) {
    Throws { Resolve-BifrostRoot $path } 'drive roots, network/relative paths, sync folders and ambiguous paths are rejected'
}
$target = Join-Path $root 'target'; $junction = Join-Path $root 'junction'
$null = [IO.Directory]::CreateDirectory($target)
New-Item -ItemType Junction -Path $junction -Target $target | Out-Null
Throws { Resolve-BifrostRoot (Join-Path $junction 'data') } 'installation cannot traverse a junction into another directory'
Check ((Test-BifrostHost 'bifrost.example.org') -and -not (Test-BifrostHost 'https://bifrost.example.org/path') -and
    -not (Test-BifrostHost '127.0.0.1') -and -not (Test-BifrostHost '*.example.org')) 'production hostnames reject URLs, addresses and wildcard bindings'
$cert = [pscustomobject]@{HasPrivateKey=$true;NotBefore=(Get-Date).AddDays(-1);NotAfter=(Get-Date).AddDays(30);DnsNameList=@([pscustomobject]@{Unicode='*.example.org'});EnhancedKeyUsageList=@([pscustomobject]@{ObjectId='1.3.6.1.5.5.7.3.1'})}
Check ((Test-BifrostCertificate $cert 'bifrost.example.org') -and -not (Test-BifrostCertificate $cert 'one.two.example.org') -and -not (Test-BifrostCertificate $cert 'example.org')) 'wildcard certificates match exactly one DNS label'
$cert.HasPrivateKey=$false
Check (-not (Test-BifrostCertificate $cert 'bifrost.example.org')) 'certificate without private key cannot be selected'
$cert.HasPrivateKey=$true; $cert.NotAfter=(Get-Date).AddDays(-1)
Check (-not (Test-BifrostCertificate $cert 'bifrost.example.org')) 'expired certificate cannot be selected'
$cert.NotAfter=(Get-Date).AddDays(30); $cert.EnhancedKeyUsageList=@([pscustomobject]@{ObjectId='1.3.6.1.5.5.7.3.2'})
Check (-not (Test-BifrostCertificate $cert 'bifrost.example.org')) 'client-authentication-only certificate cannot be used for HTTPS'
$settings = [pscustomobject]@{
    BifrostInstaller=[pscustomobject]@{Version=1;RootDirectory=$root;SiteName='Bifrost';HostName='bifrost.example.org';Port=443}
    Authentication=[pscustomobject]@{Provider='Entra';AllowLocalDemo=$false}; AllowedHosts='bifrost.example.org'
    Storage=[pscustomobject]@{DataDirectory=(Join-Path $root 'data')}
    AzureAd=[pscustomobject]@{TenantId='11111111-1111-1111-1111-111111111111';ClientId='22222222-2222-2222-2222-222222222222';ClientSecret='fixture-only'}
    Adlumin=[pscustomobject]@{TenantId='fixture-adlumin-tenant';ApiKey='fixture-only';PaginationMode='Scroll'}
}
Assert-BifrostSettings $settings $root
Check $true 'owned Entra deployment settings validate without exposing credentials'
$settings.Authentication.AllowLocalDemo=$true
Throws { Assert-BifrostSettings $settings $root } 'production cannot enable local demo access'
$settings.Authentication.AllowLocalDemo=$false; $settings.Storage.DataDirectory=(Join-Path $root 'releases')
Throws { Assert-BifrostSettings $settings $root } 'permanent evidence cannot be redirected into releases'
$settings.Storage.DataDirectory=(Join-Path $root 'data'); $settings.BifrostInstaller.SiteName="Bad'name"
Throws { Assert-BifrostSettings $settings $root } 'site names cannot inject IIS configuration selectors'
$settings.BifrostInstaller.SiteName='Bifrost'; $settings.AzureAd.ClientSecret=''
Throws { Assert-BifrostSettings $settings $root } 'missing required production credentials fail before deployment'
$settings.AzureAd.ClientSecret='fixture-only'
$settingsFolder = Join-Path $root 'data\settings'
$null = [IO.Directory]::CreateDirectory($settingsFolder)
$settingsDb = Join-Path $settingsFolder 'settings.db'
Set-Content -LiteralPath $settingsDb -Value 'synthetic database marker'
$settings.AzureAd.ClientSecret=''; $settings.Authentication.Provider=''
Assert-BifrostSettings $settings $root
Check $true 'migrated installations retain bootstrap validation without requiring plaintext credentials again'
Remove-Item -LiteralPath $settingsDb
$settings.AzureAd.ClientSecret='fixture-only'; $settings.Authentication.Provider='Entra'
$sid = New-Object Security.Principal.SecurityIdentifier('S-1-5-82-111-222-333-444-555')
$read = New-BifrostAcl $sid 'ReadAndExecute'; $modify = New-BifrostAcl $sid 'Modify'; $private = New-BifrostAcl
$rules = @($read.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
Check ($read.AreAccessRulesProtected -and $rules.Count -eq 3 -and @($rules | Where-Object { $_.IdentityReference.Value -eq $sid.Value -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write) }).Count -eq 0) 'releases/configuration ACL grants pool read access without write and disables inherited public access'
Check (@($modify.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $sid.Value -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify }).Count -eq 1 -and
    @($private.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])).Count -eq 2) 'data gets pool Modify while private setup/backups stay limited to SYSTEM and Administrators'

# Exercise site provisioning using in-memory IIS state; all mutations are intercepted.
$script:poolExists=$false; $script:siteExists=$false; $script:shared=$false; $script:mutations=New-Object Collections.Generic.List[object]
$script:environment=@{}
function Test-Path { param($LiteralPath) if ($LiteralPath -eq 'IIS:\AppPools\Bifrost') { return $script:poolExists }; if ($LiteralPath -eq 'IIS:\Sites\Bifrost') { return $script:siteExists }; if ($LiteralPath -like '*\settings\settings.db') { return $false }; throw 'Unexpected path' }
function Get-Website { if ($script:shared) { [pscustomobject]@{name='Other';applicationPool='Bifrost'} } }
function Get-WebApplication { }
function New-WebAppPool { param($Name) $script:poolExists=$true; $script:mutations.Add(@{command='pool';name=$Name}) }
function Set-ItemProperty { param($LiteralPath,$Name,$Value) $script:mutations.Add(@{command='property';path=$LiteralPath;name=$Name;value=$Value}) }
function Get-WebConfiguration { param($PSPath,$Filter,$Location,$ErrorAction) if ($Filter -match "environmentVariables/add\[@name='([^']+)'\]") { return $script:environment[$Matches[1]] }; return $null }
function Add-WebConfigurationProperty { param($PSPath,$Filter,$Name,$Value) $script:environment[$Value.name]=[pscustomobject]@{value=$Value.value}; $script:mutations.Add(@{command='environment-add';name=$Value.name}) }
function Set-WebConfigurationProperty { param($PSPath,$Filter,$Location,$Name,$Value) if ($Filter -match "environmentVariables/add\[@name='([^']+)'\]") { $script:environment[$Matches[1]].value=$Value }; $script:mutations.Add(@{command='configuration';location=$Location}) }
function New-Website { param($Name,$PhysicalPath,$ApplicationPool,$IPAddress,$Port,$HostHeader,[switch]$Ssl,$SslFlags) $script:siteExists=$true; $script:mutations.Add(@{command='site';name=$Name;path=$PhysicalPath;ssl=$Ssl.IsPresent;flags=$SslFlags;port=$Port}) }
function Get-WebBinding { param($Name,$Protocol,$Port,$HostHeader) $binding=[pscustomobject]@{bindingInformation='*:443:bifrost.example.org'}; $binding | Add-Member -MemberType ScriptMethod -Name AddSslCertificate -Value { param($thumb,$store) $script:mutations.Add(@{command='certificate';thumb=$thumb;store=$store}) }; return $binding }
function Set-WebBinding { param($Name,$BindingInformation,$PropertyName,$Value) $script:mutations.Add(@{command='binding';name=$Name;value=$Value}) }
$config = Join-Path $root 'config\iis.settings.json'
Initialize-BifrostSite $settings $root $config ('A'*40)
Check (@($script:mutations | Where-Object { $_.command -eq 'site' -and $_.ssl -and $_.flags -eq 1 -and $_.port -eq 443 }).Count -eq 1) 'new site starts with HTTPS and SNI rather than a shared default certificate binding'
Check ($script:environment.ASPNETCORE_ENVIRONMENT.value -eq 'Production' -and $script:environment.BIFROST_CONFIG_FILE.value -eq $config -and $script:environment.Count -eq 2) 'app pool receives only the production environment and external config path, not API credentials'
Check (@($script:mutations | Where-Object { $_.name -eq 'managedRuntimeVersion' -and $_.value -eq '' }).Count -eq 1 -and
    @($script:mutations | Where-Object { $_.name -eq 'enable32BitAppOnWin64' -and $_.value -eq $false }).Count -eq 1) 'application pool uses No Managed Code and 64-bit execution'
$script:mutations.Clear()
Initialize-BifrostSite $settings $root $config ('A'*40)
Check (@($script:mutations | Where-Object { $_.command -in @('pool','site','environment-add') }).Count -eq 0) 'rerunning setup updates existing owned settings without duplicating pools, sites or variables'
$settings.BifrostInstaller | Add-Member -NotePropertyName GmsaAccount -NotePropertyValue 'EXAMPLE\bifrost-gmsa$' -Force
Assert-BifrostSettings $settings $root
$script:mutations.Clear()
Initialize-BifrostSite $settings $root $config ('A'*40)
Check (@($script:mutations | Where-Object { $_.name -eq 'processModel' -and $_.value.identityType -eq 3 -and $_.value.userName -eq 'EXAMPLE\bifrost-gmsa$' -and $_.value.password -eq '' }).Count -eq 1) 'configured gMSA survives installer setup without a stored password'
$settings.BifrostInstaller.GmsaAccount = 'EXAMPLE\ordinary-user'
Throws { Assert-BifrostSettings $settings $root } 'installer rejects a non-gMSA identity in the passwordless service-account setting'
$settings.BifrostInstaller.GmsaAccount = 'EXAMPLE\bifrost-gmsa$'
$script:mutations.Clear(); $script:shared=$true
Throws { Initialize-BifrostSite $settings $root $config ('A'*40) } 'shared app pool is rejected'
Check ($script:mutations.Count -eq 0) 'shared pool rejection occurs before any IIS mutation'

# Verify the Hosting Bundle gates without downloading or launching an installer.
$script:hostingUrl='https://builds.dotnet.microsoft.com/dotnet/Hosting/10.0.1/dotnet-hosting-win.exe'
$script:hostingHash='A'*128; $script:downloadHash='A'*128; $script:signatureStatus='Valid'
$script:publisher='CN=Microsoft Corporation, O=Microsoft Corporation'; $script:hostingExit=3010
$script:hostingRegistered=$false; $script:launched=0; $script:downloaded=0
function Invoke-RestMethod {
    param($Uri,$TimeoutSec)
    if ($Uri -ne 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json') { throw 'Unexpected metadata source' }
    return @{'latest-release'='10.0.1';releases=@(@{'release-version'='10.0.1';'aspnetcore-runtime'=@{files=@(@{name='dotnet-hosting-win.exe';url=$script:hostingUrl;hash=$script:hostingHash})}})}
}
function Set-Acl { param($LiteralPath,$AclObject) }
function Invoke-WebRequest { param([switch]$UseBasicParsing,$Uri,$OutFile,$TimeoutSec) $script:downloaded++ }
function Get-FileHash { param($LiteralPath,$Algorithm) if ($Algorithm -ne 'SHA512') { throw 'Wrong hash algorithm' }; return @{Hash=$script:downloadHash} }
function Get-AuthenticodeSignature { param($LiteralPath) return @{Status=$script:signatureStatus;SignerCertificate=@{Subject=$script:publisher}} }
function Get-ItemProperty { param($Path,$ErrorAction) if ($script:hostingRegistered) { return @{DisplayName='Microsoft .NET 10.0.1 - Windows Server Hosting'} } }
function Start-Process {
    param($FilePath,$ArgumentList,[switch]$Wait,[switch]$PassThru,$WindowStyle)
    $script:launched++; $script:launchArguments=$ArgumentList; $script:launchHidden=$WindowStyle -eq 'Hidden'
    return @{ExitCode=$script:hostingExit}
}
$script:hostingUrl='https://example.org/not-microsoft.exe'
Throws { Install-BifrostHosting } 'Hosting Bundle rejects unexpected download hosts'
Check ($script:downloaded -eq 0 -and $script:launched -eq 0) 'untrusted download metadata causes no download or process launch'
$script:hostingUrl='https://builds.dotnet.microsoft.com/dotnet/Hosting/10.0.1/dotnet-hosting-win.exe'
$script:downloadHash='B'*128
Throws { Install-BifrostHosting } 'Hosting Bundle checksum mismatch prevents installation'
$script:downloadHash='A'*128; $script:signatureStatus='NotSigned'
Throws { Install-BifrostHosting } 'unsigned Hosting Bundle prevents installation'
$script:signatureStatus='Valid'; $script:publisher='CN=Other Publisher'
Throws { Install-BifrostHosting } 'non-Microsoft publisher prevents installation'
Check ($script:launched -eq 0) 'checksum and publisher failures never execute the downloaded file'
$script:publisher='CN=Microsoft Corporation, O=Microsoft Corporation'
Install-BifrostHosting
Check ($script:launched -eq 1 -and $script:launchHidden -and $script:launchArguments -contains '/install' -and $script:launchArguments -contains '/norestart') 'verified bundle accepts reboot-required result without automatically restarting Windows'
$script:hostingRegistered=$true; $script:hostingExit=0
Install-BifrostHosting
Check ($script:launchArguments -contains '/repair') 'existing matching Hosting Bundle is repaired after IIS provisioning'
$script:hostingExit=1603
Throws { Install-BifrostHosting } 'failed Hosting Bundle setup stops installation'
$script:delegateNow=$false; $script:delegationCalls=0; $script:failDelegation=$false
function Read-BifrostYes { param($Label) return $script:delegateNow }
function Invoke-BifrostAdDelegation {
    param($GmsaAccount,$OrganizationalUnit,$Server)
    $script:delegationCalls++
    $script:delegationArgs=@{Account=$GmsaAccount;OU=$OrganizationalUnit;Server=$Server}
    if ($script:failDelegation) { throw 'Synthetic OU access denied' }
}
$settings | Add-Member -NotePropertyName Remediation -NotePropertyValue @{ActiveDirectory=@{SearchBase='OU=Staff,DC=example,DC=org';Server='dc.example.org'}} -Force
Request-BifrostAdDelegation $settings
Check ($script:delegationCalls -eq 0) 'AD delegation is skipped unless explicitly selected in the installer'
$script:delegateNow=$true
Request-BifrostAdDelegation $settings
Check ($script:delegationCalls -eq 1 -and $script:delegationArgs.Account -eq 'EXAMPLE\bifrost-gmsa$' -and
    $script:delegationArgs.OU -eq 'OU=Staff,DC=example,DC=org' -and $script:delegationArgs.Server -eq 'dc.example.org') 'installer passes the configured gMSA, OU and DC to the delegation helper'
Request-BifrostAdDelegation ([pscustomobject]@{BifrostInstaller=@{}})
Check ($script:delegationCalls -eq 2 -and -not $script:delegationArgs.Account -and -not $script:delegationArgs.OU -and -not $script:delegationArgs.Server) 'missing AD settings are left for the interactive helper to request'
$script:failDelegation=$true
Request-BifrostAdDelegation $settings 3>$null
Check ($script:delegationCalls -eq 3) 'OU access denial does not undo a completed IIS installation or retry delegation'
Write-Output "$script:checks installer checks passed."
