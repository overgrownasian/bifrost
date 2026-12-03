#requires -Version 5.1
<#
.SYNOPSIS
Interactive installation of Bifrost on a dedicated Windows Server / IIS site.
.DESCRIPTION
Run in elevated, 64-bit Windows PowerShell 5.1. Supply a verified publish bundle
containing bifrost.zip and manifest.json. Existing installations reuse their
protected configuration. No credentials are accepted as command-line arguments.
#>
[CmdletBinding()]
param([string]$PackageDirectory, [string]$InstallDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Grant-BifrostAdPermissions.ps1')

function Read-BifrostValue([string]$Label, [string]$Default = '', [switch]$Optional) {
    while ($true) {
        $prompt = $Label
        if ($Default) { $prompt += " [$Default]" }
        $value = (Read-Host $prompt).Trim()
        if (-not $value) { $value = $Default }
        if ($value -or $Optional) { return $value }
        Write-Host 'A value is required.' -ForegroundColor Yellow
    }
}
function Read-BifrostYes([string]$Label) { return (Read-Host "$Label [y/N]") -match '^(y|yes)$' }
function Read-BifrostSecret([string]$Label, [switch]$Optional) {
    while ($true) {
        $secure = Read-Host $Label -AsSecureString
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $value = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer); $secure.Dispose() }
        if (($Optional -or -not [string]::IsNullOrWhiteSpace($value)) -and $value.Length -le 8192 -and $value -notmatch '[\x00-\x1f\x7f]') { return $value }
        Write-Host 'Enter a nonempty credential without control characters (maximum 8192 characters).' -ForegroundColor Yellow
    }
}
function Resolve-BifrostRoot([string]$Path) {
    if ($Path -notmatch '^[a-zA-Z]:[\\/]' -or $Path -match '[*?<>|]' -or $Path.Substring(2).Contains(':')) { throw 'Use an absolute directory on a local drive, such as C:\Bifrost.' }
    # Windows PowerShell normalizes away trailing dots/spaces; reject them before normalization.
    foreach ($segment in $Path.Substring(3).Split([char[]]@('\','/'))) {
        if ($segment -notin @('.','..') -and $segment -match '[. ]$') { throw 'Installation paths cannot contain trailing dots or spaces.' }
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\','/')) { throw 'The installation directory cannot be a drive root.' }
    foreach ($segment in $full.Substring(3).Split([char[]]@('\','/'))) {
        if ($segment -match '[. ]$|^OneDrive($|[ -])') { throw 'Use a dedicated local directory outside OneDrive, without trailing dots or spaces.' }
    }
    $ancestor = $full
    while ($ancestor) {
        if (Test-Path -LiteralPath $ancestor) {
            $entry = Get-Item -LiteralPath $ancestor -Force
            if (-not $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Installation paths cannot pass through files, junctions or symbolic links.' }
        }
        $ancestor = [IO.Path]::GetDirectoryName($ancestor)
    }
    return $full
}
function Test-BifrostHost([string]$Name) {
    return $Name.Length -le 253 -and $Name.Contains('.') -and $Name -match '^[a-zA-Z0-9.-]+$' -and [uri]::CheckHostName($Name) -eq [UriHostNameType]::Dns -and -not $Name.EndsWith('.')
}
function Test-BifrostCertificate($Certificate, [string]$DnsName) {
    if (-not $Certificate.HasPrivateKey -or $Certificate.NotBefore -gt (Get-Date) -or $Certificate.NotAfter -le (Get-Date)) { return $false }
    $eku = @($Certificate.EnhancedKeyUsageList | ForEach-Object { [string]$_.ObjectId })
    if ($eku.Count -gt 0 -and $eku -notcontains '1.3.6.1.5.5.7.3.1' -and $eku -notcontains '2.5.29.37.0') { return $false }
    foreach ($entry in $Certificate.DnsNameList) {
        $name = [string]$entry.Unicode
        if ($name -ieq $DnsName) { return $true }
        if ($name.StartsWith('*.') -and $DnsName.Contains('.') -and $DnsName.Substring($DnsName.IndexOf('.') + 1) -ieq $name.Substring(2)) { return $true }
    }
    return $false
}
function Assert-BifrostSettings($Settings, [string]$Root) {
    $installation = $Settings.BifrostInstaller
    $databaseSettings = Test-Path -LiteralPath (Join-Path $Root 'data\settings\settings.db') -PathType Leaf
    if ($installation.GmsaAccount -and $installation.GmsaAccount -notmatch '^[a-zA-Z0-9_.-]+\\[a-zA-Z0-9_.-]+\$$') { throw 'Use a gMSA identity in DOMAIN\account$ format, without a password.' }
    if ($installation.Version -ne 1 -or $installation.RootDirectory -ine $Root -or $installation.SiteName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,79}$' -or
        -not (Test-BifrostHost $installation.HostName) -or $installation.Port -lt 1 -or $installation.Port -gt 65535) { throw 'Invalid installer ownership settings. Use the manual IIS deployment instructions for existing unmanaged sites.' }
    if ((-not $databaseSettings -and $Settings.Authentication.Provider -ne 'Entra') -or $Settings.Authentication.AllowLocalDemo -ne $false -or
        $Settings.AllowedHosts -ine $installation.HostName -or $Settings.Storage.DataDirectory -ine (Join-Path $Root 'data')) { throw 'The server authentication, hostname or storage settings do not match this installation.' }
    if ($databaseSettings) { return } # Application startup decrypts and validates the migrated configuration.
    foreach ($field in 'TenantId','ClientId') {
        $guid = [guid]::Empty
        if (-not [guid]::TryParse([string]$Settings.AzureAd.$field, [ref]$guid) -or $guid -eq [guid]::Empty) { throw "Enter a valid Entra $field GUID." }
    }
    foreach ($value in @($Settings.AzureAd.ClientSecret, $Settings.Adlumin.TenantId, $Settings.Adlumin.ApiKey)) {
        if ([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 8192 -or $value -match '[\x00-\x1f\x7f]') { throw 'Entra client secret and Adlumin tenant/API credentials are required and must not contain control characters.' }
    }
    if ($Settings.Adlumin.TenantId.Length -gt 256 -or $Settings.Adlumin.PaginationMode -notin @('Scroll','Page')) { throw 'Adlumin tenant or pagination settings are invalid.' }
}
function New-BifrostAcl([System.Security.Principal.SecurityIdentifier]$AppSid, [string]$Rights = 'ReadAndExecute') {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    if ($AppSid) { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($AppSid, $Rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
    return $acl
}
function Test-BifrostHosting {
    $dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $module = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
    if (-not (Test-Path -LiteralPath $dotnet) -or -not (Test-Path -LiteralPath $module)) { return $false }
    $runtimes = @(& $dotnet --list-runtimes)
    if ($LASTEXITCODE -ne 0 -or @($runtimes -match '^Microsoft.AspNetCore.App 10\.0\.').Count -eq 0 -or @($runtimes -match '^Microsoft.NETCore.App 10\.0\.').Count -eq 0) { return $false }
    try { Import-Module WebAdministration; return @(Get-WebGlobalModule -Name AspNetCoreModuleV2).Count -eq 1 }
    catch { return $false }
}
function Install-BifrostHosting {
    # Only Microsoft's .NET 10 release feed chooses the installer; verify its hash and publisher.
    $metadata = Invoke-RestMethod 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json' -TimeoutSec 60
    $release = @($metadata.releases | Where-Object { $_.'release-version' -eq $metadata.'latest-release' })
    if ($release.Count -ne 1 -or $release[0].'release-version' -notmatch '^10\.0\.\d+$') { throw 'Microsoft did not return a stable .NET 10 release.' }
    $bundle = @($release[0].'aspnetcore-runtime'.files | Where-Object { $_.name -eq 'dotnet-hosting-win.exe' })
    if ($bundle.Count -ne 1) { throw 'Microsoft did not return one .NET 10 Hosting Bundle.' }
    $uri = [uri]$bundle[0].url
    if ($uri.Scheme -ne 'https' -or $uri.Host -notin @('builds.dotnet.microsoft.com','download.visualstudio.microsoft.com') -or $uri.UserInfo -or $bundle[0].hash -notmatch '^[0-9a-fA-F]{128}$') { throw 'Unexpected Hosting Bundle download metadata.' }
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('bifrost-hosting-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($folder) | Out-Null
    Set-Acl -LiteralPath $folder -AclObject (New-BifrostAcl)
    $installer = Join-Path $folder 'dotnet-hosting.exe'
    Write-Host 'Downloading and verifying the Microsoft .NET 10 Hosting Bundle...'
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $installer -TimeoutSec 600 | Out-Null
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA512).Hash -ine $bundle[0].hash) { throw 'Hosting Bundle checksum verification failed.' }
    $signature = Get-AuthenticodeSignature -LiteralPath $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)CN=Microsoft Corporation(,|$)') { throw 'Hosting Bundle Microsoft publisher signature verification failed.' }
    $registered = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like '*Windows Server Hosting*' -and $_.DisplayName -like ('*' + $release[0].'release-version' + '*') })
    $operation = if ($registered.Count) { '/repair' } else { '/install' }
    $process = Start-Process -FilePath $installer -ArgumentList $operation,'/quiet','/norestart' -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -notin @(0,3010,1641)) { throw "Hosting Bundle installation failed (exit $($process.ExitCode)). Inspect its setup logs on this server." }
    Write-Host 'Hosting Bundle installed. Restart Windows, then run this script again. Other IIS sites were not restarted by this script.' -ForegroundColor Yellow
}
function Set-BifrostPoolEnvironment([string]$Pool, [string]$Name, [string]$Value) {
    $filter = "system.applicationHost/applicationPools/add[@name='$Pool']/environmentVariables"
    $existing = Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$filter/add[@name='$Name']"
    if ($existing) { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$filter/add[@name='$Name']" -Name value -Value $Value }
    else { Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -Name '.' -Value @{name=$Name;value=$Value} }
}
function Initialize-BifrostSite($Settings, [string]$Root, [string]$ConfigFile, [string]$Thumbprint) {
    $name = $Settings.BifrostInstaller.SiteName
    $dnsName = $Settings.BifrostInstaller.HostName
    $port = [int]$Settings.BifrostInstaller.Port
    $poolPath = "IIS:\AppPools\$name"
    $sitePath = "IIS:\Sites\$name"
    if (Test-Path -LiteralPath $poolPath) {
        $uses = @(Get-Website | Where-Object { $_.applicationPool -eq $name -and $_.name -ne $name }) + @(Get-WebApplication | Where-Object { $_.applicationPool -eq $name })
        if ($uses.Count) { throw 'The selected application pool is shared. No IIS settings were changed.' }
    } else { New-WebAppPool -Name $name | Out-Null }
    foreach ($property in @{managedRuntimeVersion='';managedPipelineMode='Integrated';enable32BitAppOnWin64=$false;startMode='AlwaysRunning';'processModel.loadUserProfile'=$true;'processModel.idleTimeout'=[TimeSpan]::Zero}.GetEnumerator()) {
        Set-ItemProperty -LiteralPath $poolPath -Name $property.Key -Value $property.Value
    }
    if ($Settings.BifrostInstaller.GmsaAccount) {
        Set-ItemProperty -LiteralPath $poolPath -Name processModel -Value @{identityType=3;userName=[string]$Settings.BifrostInstaller.GmsaAccount;password=''}
    } else { Set-ItemProperty -LiteralPath $poolPath -Name 'processModel.identityType' -Value 4 }
    Set-BifrostPoolEnvironment $name 'ASPNETCORE_ENVIRONMENT' 'Production'
    Set-BifrostPoolEnvironment $name 'BIFROST_CONFIG_FILE' $ConfigFile
    if (-not (Test-Path -LiteralPath $sitePath)) {
        New-Website -Name $name -PhysicalPath (Join-Path $Root 'bootstrap') -ApplicationPool $name -IPAddress '*' -Port $port -HostHeader $dnsName -Ssl -SslFlags 1 | Out-Null
    }
    $binding = Get-WebBinding -Name $name -Protocol https -Port $port -HostHeader $dnsName
    Set-WebBinding -Name $name -BindingInformation $binding.bindingInformation -PropertyName sslFlags -Value 1
    $binding.AddSslCertificate($Thumbprint, 'My')
    Set-ItemProperty -LiteralPath $sitePath -Name 'applicationDefaults.preloadEnabled' -Value $true
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $name -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $true
    foreach ($method in 'windowsAuthentication','basicAuthentication') {
        if (Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $name -Filter "system.webServer/security/authentication/$method" -ErrorAction SilentlyContinue) {
            Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $name -Filter "system.webServer/security/authentication/$method" -Name enabled -Value $false
        }
    }
}
function Grant-BifrostDirectory([string]$Path, [System.Security.Principal.SecurityIdentifier]$AppSid, [string]$Rights, [bool]$Reuse) {
    if ($Reuse) {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($AppSid, $Rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    } else { $acl = New-BifrostAcl $AppSid $Rights }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Request-BifrostAdDelegation($Settings) {
    if (-not (Read-BifrostYes 'Delegate on-premises AD user permissions to the gMSA now? (requires OU delegation rights)')) { return }
    try {
        Invoke-BifrostAdDelegation -GmsaAccount ([string]$Settings.BifrostInstaller.GmsaAccount) `
            -OrganizationalUnit ([string]$Settings.Remediation.ActiveDirectory.SearchBase) -Server ([string]$Settings.Remediation.ActiveDirectory.Server)
    } catch {
        Write-Warning "AD delegation was not confirmed: $($_.Exception.Message)"
        Write-Host 'The IIS installation remains in place. Run Grant-BifrostAdPermissions.ps1 separately under an account authorized to delegate the selected OU.'
    }
}
function Invoke-BifrostInstaller {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) { throw 'Run this installer in 64-bit Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.' }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open Windows PowerShell with Run as administrator, then run this script.' }
    if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1 -or [Environment]::OSVersion.Version.Build -lt 17763) { throw 'This installer targets Windows Server 2019 or later, with IIS 10.' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Write-Host "`nBIFROST / IIS installation" -ForegroundColor Cyan
    Write-Host 'Use a dedicated site, local storage, production DNS and a trusted HTTPS certificate.'
    if (-not $PackageDirectory) { $PackageDirectory = Read-BifrostValue 'Folder containing bifrost.zip and manifest.json' $PSScriptRoot }
    $package = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
    try { $manifest = Get-Content -LiteralPath (Join-Path $package 'manifest.json') -Raw | ConvertFrom-Json }
    catch { throw 'Cannot read the package manifest. Select an extracted Bifrost publish bundle.' }
    if ($manifest.commit -notmatch '^[0-9a-f]{40}$') { throw 'The package manifest has an invalid build commit.' }
    & (Join-Path $PSScriptRoot 'Test-Package.ps1') -PackageDirectory $package -ExpectedCommit $manifest.commit | Out-Host
    if (-not $InstallDirectory) { $InstallDirectory = Read-BifrostValue 'Dedicated installation directory' (Join-Path $env:SystemDrive 'Bifrost') }
    $root = Resolve-BifrostRoot $InstallDirectory
    $configFile = Join-Path $root 'config\iis.settings.json'
    $reuse = Test-Path -LiteralPath $configFile -PathType Leaf
    if ($reuse) {
        foreach ($directory in 'config','data','releases','bootstrap','backups') { $null = Resolve-BifrostRoot (Join-Path $root $directory) }
        if ((Get-Item -LiteralPath $configFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The configuration file cannot be a symbolic link.' }
        try { $settings = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json }
        catch { throw 'The protected server configuration is not valid JSON. Its contents were not displayed.' }
        Assert-BifrostSettings $settings $root
        Write-Host 'Reusing this installation and its existing credentials. Configuration will not be overwritten.'
    } else {
        if ((Test-Path -LiteralPath $root) -and @(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Choose a new or empty installation directory. Existing files were not changed.' }
        $siteName = Read-BifrostValue 'Dedicated IIS site and application pool name' 'Bifrost'
        $dnsName = (Read-BifrostValue 'Production DNS hostname (no https:// or path)').ToLowerInvariant()
        $portText = Read-BifrostValue 'HTTPS port' '443'
        $port = 0
        if (-not [int]::TryParse($portText, [ref]$port)) { throw 'HTTPS port must be a number from 1 to 65535.' }
        if ($siteName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,79}$' -or -not (Test-BifrostHost $dnsName) -or $port -lt 1 -or $port -gt 65535) { throw 'Use a plain site name, a valid DNS hostname and a port from 1 to 65535.' }
        $settings = [pscustomobject]@{
            BifrostInstaller = @{Version=1;RootDirectory=$root;SiteName=$siteName;HostName=$dnsName;Port=$port}
            Storage = @{DataDirectory=(Join-Path $root 'data')}; AllowedHosts=$dnsName
            Organization = @{Name=(Read-BifrostValue 'Organization name')}
            Authentication = @{Provider='Entra';AllowLocalDemo=$false}
            AzureAd = @{}; Adlumin = @{}; IpInfo = @{}; AbuseIpDb = @{}
        }
    }
    $installation = $settings.BifrostInstaller
    $siteName = [string]$installation.SiteName; $dnsName = [string]$installation.HostName; $port = [int]$installation.Port
    $certificates = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { Test-BifrostCertificate $_ $dnsName } | Sort-Object NotAfter -Descending)
    if (-not $certificates.Count) { throw "Install a valid server certificate with its private key for $dnsName in Local Computer > Personal, then rerun. No self-signed certificate was created." }
    Write-Host "`nHTTPS certificates for $dnsName :"
    for ($i=0; $i -lt $certificates.Count; $i++) { Write-Host ("{0}. {1} | expires {2:d} | {3}" -f ($i+1),$certificates[$i].Subject,$certificates[$i].NotAfter,$certificates[$i].Thumbprint) }
    $choice = 0
    if (-not [int]::TryParse((Read-BifrostValue 'Certificate number' '1'), [ref]$choice) -or $choice -lt 1 -or $choice -gt $certificates.Count) { throw 'Choose a listed certificate number.' }
    $certificate = $certificates[$choice-1]
    Import-Module ServerManager
    $missing = @(Get-WindowsFeature Web-Server,Web-Scripting-Tools,Web-Mgmt-Console,Web-AppInit | Where-Object { -not $_.Installed })
    $hostingNeeded = -not (Test-BifrostHosting) -or @($missing | Where-Object Name -eq 'Web-Server').Count -gt 0
    if (@($missing | Where-Object Name -eq 'Web-Server').Count -eq 0 -and (Get-Module -ListAvailable WebAdministration)) {
        Import-Module WebAdministration
        $existingSite = Get-Website | Where-Object name -eq $siteName
        $existingPool = Test-Path -LiteralPath "IIS:\AppPools\$siteName"
        if (-not $reuse -and ($existingSite -or $existingPool)) { throw 'This site or pool name is already in use. Choose a new dedicated name.' }
        if ($existingSite) {
            $path = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($existingSite.physicalPath))
            if ($existingSite.applicationPool -ne $siteName -or -not $path.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or
                -not (Get-WebBinding -Name $siteName -Protocol https -Port $port -HostHeader $dnsName)) { throw 'Existing IIS site does not match this installation. No site settings were changed.' }
        }
        foreach ($site in Get-Website) {
            if ($site.name -ne $siteName -and (Get-WebBinding -Name $site.name -Protocol https -Port $port -HostHeader $dnsName)) { throw 'Another IIS site already uses this HTTPS hostname and port.' }
        }
    }
    if (-not $reuse -and -not $hostingNeeded) {
        if (Read-BifrostYes 'Run the application pool as an existing gMSA for on-premises AD remediation?') {
            $settings.BifrostInstaller.GmsaAccount = Read-BifrostValue 'Installed gMSA identity (DOMAIN\gMSA_Bifrost$, no password)'
        }
        $settings.AzureAd = @{Instance='https://login.microsoftonline.com/';TenantId=(Read-BifrostValue 'Entra tenant ID');ClientId=(Read-BifrostValue 'Entra application/client ID');ClientSecret=(Read-BifrostSecret 'Entra client secret VALUE')}
        $settings.Adlumin = @{TenantId=(Read-BifrostValue 'Adlumin tenant ID (separate from Entra)');ApiKey=(Read-BifrostSecret 'Adlumin API key');PaginationMode=(Read-BifrostValue 'Adlumin pagination mode' 'Scroll')}
        $settings.IpInfo = @{ApiKey=(Read-BifrostSecret 'IPinfo Lite API key (Enter to skip)' -Optional)}
        $settings.AbuseIpDb = @{ApiKey=(Read-BifrostSecret 'AbuseIPDB API key (Enter to skip)' -Optional)}
        Assert-BifrostSettings $settings $root
    }
    $openFirewall = -not $reuse -and (Read-BifrostYes "Add a Windows Firewall TCP $port rule for Domain/Private networks?")
    $authority = 'https://' + $dnsName + $(if ($port -ne 443) { ':' + $port })
    Write-Host "`nReview installation" -ForegroundColor Cyan
    Write-Host "Site/pool: $siteName | Address: $authority | Build: $($manifest.commit)"
    Write-Host "Application pool identity: $(if ($installation.GmsaAccount) { $installation.GmsaAccount } else { 'ApplicationPoolIdentity' })"
    Write-Host "Releases: $root\releases | Permanent data: $root\data | Configuration: $configFile"
    Write-Host "Certificate: $($certificate.Thumbprint) | Missing IIS features: $($missing.Name -join ', ')"
    Write-Host "Install/repair .NET 10 Hosting Bundle: $hostingNeeded | Add firewall rule: $openFirewall"
    if ($hostingNeeded) { Write-Host 'This pass installs prerequisites only. Restart Windows and rerun to configure credentials and deploy.' -ForegroundColor Yellow }
    Write-Host "Entra Web redirect: $authority/signin-oidc | Signed-out callback: $authority/signout-callback-oidc"
    Write-Host 'Assign investigators the Bifrost.Investigator app role. Graph uses this Entra app unless configured separately.'
    Write-Host 'Initial credentials bootstrap the encrypted Settings database at first startup. Manage later changes with Bifrost.Admin in Settings. Existing evidence and releases are retained.'
    if ((Read-Host 'Type INSTALL to apply these changes') -cne 'INSTALL') { Write-Host 'Cancelled. No installation changes were applied.'; return 0 }
    if ($missing.Count) {
        $installed = Install-WindowsFeature -Name $missing.Name -IncludeManagementTools
        if (-not $installed.Success) { throw 'IIS feature installation failed. Inspect Windows Server Manager.' }
        if ($installed.RestartNeeded -eq 'Yes') { Write-Host 'Restart Windows and rerun this script to finish installation.' -ForegroundColor Yellow; return 3010 }
    }
    if ($hostingNeeded) { Install-BifrostHosting; return 3010 }
    Import-Module WebAdministration
    if (-not $reuse) {
        [IO.Directory]::CreateDirectory($root) | Out-Null
        Set-Acl -LiteralPath $root -AclObject (New-BifrostAcl)
        foreach ($directory in 'config','data','releases','bootstrap','backups') { [IO.Directory]::CreateDirectory((Join-Path $root $directory)) | Out-Null }
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($settings | ConvertTo-Json -Depth 12))
        $stream = New-Object IO.FileStream($configFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose(); [Array]::Clear($bytes,0,$bytes.Length) }
    }
    Initialize-BifrostSite $settings $root $configFile $certificate.Thumbprint
    $poolAccount = if ($settings.BifrostInstaller.GmsaAccount) { [string]$settings.BifrostInstaller.GmsaAccount } else { "IIS AppPool\$siteName" }
    $account = New-Object Security.Principal.NTAccount($poolAccount)
    $appSid = $account.Translate([Security.Principal.SecurityIdentifier])
    # Re-runs preserve explicit permissions for backup services and other configured operators.
    Grant-BifrostDirectory $root $appSid 'ReadAndExecute' $reuse
    foreach ($directory in 'config','releases','bootstrap') { Grant-BifrostDirectory (Join-Path $root $directory) $appSid 'ReadAndExecute' $reuse }
    Grant-BifrostDirectory (Join-Path $root 'data') $appSid 'Modify' $reuse
    if (-not $reuse) { Set-Acl -LiteralPath (Join-Path $root 'backups') -AclObject (New-BifrostAcl) }
    if ($openFirewall) { New-NetFirewallRule -Name ('Bifrost-' + [guid]::NewGuid().ToString('N')) -DisplayName "Bifrost $siteName HTTPS" -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow -Profile Domain,Private | Out-Null }
    if ((Get-WebAppPoolState -Name $siteName).Value -ne 'Started') { Start-WebAppPool -Name $siteName }
    if ((Get-Website | Where-Object name -eq $siteName).State -ne 'Started') { Start-Website -Name $siteName }
    $deployment = @{PackageDirectory=$package;ExpectedCommit=$manifest.commit;SiteName=$siteName;ReleasesDirectory=(Join-Path $root 'releases');DataDirectory=(Join-Path $root 'data');HealthUrl=($authority + '/healthz');DeploymentId=([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString() + '-1')}
    & (Join-Path $PSScriptRoot 'Deploy-Iis.ps1') @deployment | Out-Host
    Write-Host "`nBifrost is running at $authority" -ForegroundColor Green
    Write-Host 'Next: verify investigator sign-in and a real Adlumin investigation. Health checks verify startup, not provider credentials or consent.'
    Write-Host "Configure backups for $root\data. Existing development cases and settings were not migrated."
    Request-BifrostAdDelegation $settings
    return 0
}

# Dot-sourcing loads validation/provisioning functions for tests without changing the machine.
if ($MyInvocation.InvocationName -ne '.') {
    try { exit (Invoke-BifrostInstaller) }
    catch { Write-Error $_; exit 1 }
}
