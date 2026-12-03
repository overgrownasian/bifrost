$ErrorActionPreference = 'Stop'
$script:passed = 0
function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message }; $script:passed++; Write-Output "PASS $Message" }
$folder = Join-Path ([IO.Path]::GetTempPath()) ('bifrost-ad-check-' + [guid]::NewGuid().ToString('N'))
$module = Join-Path $folder 'ActiveDirectory'
New-Item -ItemType Directory -Path $module -Force | Out-Null
$originalModulePath = $env:PSModulePath
$originalMode = $env:BIFROST_AD_TEST_MODE
$originalLog = $env:BIFROST_AD_TEST_LOG
try {
    Set-Content -LiteralPath (Join-Path $module 'ActiveDirectory.psm1') -Value @'
$script:enabled=$true
$script:passwordLastSet=[datetime]'2026-11-20T12:00:00Z'
function Get-ADDomain { param($Server) [pscustomobject]@{ NetBIOSName='EXAMPLE'; DNSRoot='example.org' } }
function Get-ADUser {
    param($LDAPFilter,$SearchBase,$Server,$ResultSetSize,$Properties,$Identity)
    if ($LDAPFilter -and $SearchBase -ne 'OU=Staff,DC=example,DC=org') { throw 'Unscoped lookup' }
    $person = [pscustomobject]@{ ObjectGUID=[guid]'33333333-3333-3333-3333-333333333333'; UserPrincipalName='alex@example.org'; Name='Synthetic Alex'; DistinguishedName='CN=Alex,OU=Staff,DC=example,DC=org'; Enabled=$script:enabled; PasswordLastSet=$script:passwordLastSet; pwdLastSet=1; adminCount=0; SID=[pscustomobject]@{ Value='S-1-5-21-1' } }
    if ($env:BIFROST_AD_TEST_MODE -eq 'protected') { $person.adminCount=1 }
    $person
    if ($env:BIFROST_AD_TEST_MODE -eq 'duplicate') { $person }
}
function Set-ADAccountPassword {
    param($Identity,$Server,[switch]$Reset,$NewPassword,[switch]$Confirm)
    if (-not $Reset -or $NewPassword -isnot [Security.SecureString]) { throw 'Unsafe password call' }
    Add-Content -LiteralPath $env:BIFROST_AD_TEST_LOG -Value 'reset'
    $script:passwordLastSet=[datetime]'2026-11-25T12:00:00Z'
}
function Set-ADUser {
    param($Identity,$Server,$ChangePasswordAtLogon,[switch]$Confirm)
    if ($env:BIFROST_AD_TEST_MODE -eq 'fail-flag') { throw 'Synthetic flag failure' }
    if (-not $ChangePasswordAtLogon) { throw 'Missing force change' }
    Add-Content -LiteralPath $env:BIFROST_AD_TEST_LOG -Value 'force-change'
}
function Disable-ADAccount { param($Identity,$Server,[switch]$Confirm) $script:enabled=$false; Add-Content -LiteralPath $env:BIFROST_AD_TEST_LOG -Value 'disable' }
function Enable-ADAccount { param($Identity,$Server,[switch]$Confirm) $script:enabled=$true; Add-Content -LiteralPath $env:BIFROST_AD_TEST_LOG -Value 'enable' }
Export-ModuleMember -Function Get-ADDomain,Get-ADUser,Set-ADAccountPassword,Set-ADUser,Disable-ADAccount,Enable-ADAccount
'@
    $env:PSModulePath = $folder + ';' + $originalModulePath
    $env:BIFROST_AD_TEST_LOG = Join-Path $folder 'calls.txt'
    $connector = (Resolve-Path (Join-Path $PSScriptRoot '../src/Bifrost/Remediation/ActiveDirectory.ps1')).Path
    $powershell = Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe'
    function Run([string]$Action, [string]$Mode = '', [string]$Login = 'alex@example.org', [string]$Id = '33333333-3333-3333-3333-333333333333', [string]$Sid = 'S-1-5-21-1') {
        $env:BIFROST_AD_TEST_MODE = $Mode
        Set-Content -LiteralPath $env:BIFROST_AD_TEST_LOG -Value ''
        $request = @{ action=$Action; login=$Login; id=$Id; sid=$Sid; password='synthetic-temporary-password'; server='dc.example.org'; searchBase='OU=Staff,DC=example,DC=org' } | ConvertTo-Json -Compress
        $output = $request | & $powershell -NoProfile -NonInteractive -File $connector
        if ($LASTEXITCODE -ne 0) { throw 'Connector process failed' }
        $output | ConvertFrom-Json
    }
    $read = Run 'Read'
    Check ($read.account.login -eq 'alex@example.org' -and $read.account.passwordChangedAt -and $read.account.sid -eq 'S-1-5-21-1') 'AD reads exact identity, SID and password date through the scoped connector'
    Check ((Run 'Read' '' 'EXAMPLE\alex').account.id -eq $read.account.id) 'qualified username resolves only in the configured domain'
    Check ((Run 'Read' '' 'OTHER\alex').status -eq 'Blocked') 'a different domain cannot silently resolve to a local same-name user'
    Check ((Run 'Disable' 'duplicate').status -eq 'Blocked' -and -not (Get-Content $env:BIFROST_AD_TEST_LOG -Raw).Trim()) 'ambiguous AD matches cannot be changed'
    Check ((Run 'Disable' 'protected').status -eq 'Blocked') 'protected AD accounts are excluded'
    Check ((Run 'Disable' '' 'alex@example.org' '44444444-4444-4444-4444-444444444444').status -eq 'Blocked') 'confirmed GUID mismatch prevents an AD write'
    Check ((Run 'Disable' -Sid 'S-1-5-21-2').status -eq 'Blocked' -and -not (Get-Content $env:BIFROST_AD_TEST_LOG -Raw).Trim()) 'changed SID prevents an AD write even when GUID and UPN match'
    Check ((Run 'Disable' -Sid '').status -eq 'Blocked') 'an old confirmation without a SID must be prepared again'
    Check ((Run 'Disable').status -eq 'Succeeded' -and (Get-Content $env:BIFROST_AD_TEST_LOG -Raw).Trim() -eq 'disable') 'AD disable is executed once and re-read for verification'
    Check ((Run 'Enable').status -eq 'Succeeded') 'AD re-enable is verified after the operation'
    $reset = Run 'ResetPassword'
    Check ($reset.status -eq 'Succeeded' -and $reset.passwordChangedAt -and (Get-Content $env:BIFROST_AD_TEST_LOG) -contains 'force-change') 'AD reset uses SecureString and retains its date before requiring change at logon'
    $partial = Run 'ResetPassword' 'fail-flag'
    Check ($partial.status -eq 'Partial' -and $partial.passwordChangedAt -and $partial.message -match 'was reset') 'failure of the force-change flag cannot hide an already completed password reset'
    Check (-not (($partial | ConvertTo-Json) -match 'synthetic-temporary-password')) 'AD results never return the password'
    Write-Output "$script:passed AD remediation checks passed."
} finally {
    $env:PSModulePath = $originalModulePath
    $env:BIFROST_AD_TEST_MODE = $originalMode
    $env:BIFROST_AD_TEST_LOG = $originalLog
    $resolved = [IO.Path]::GetFullPath($folder)
    if ($resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase) -and (Split-Path $resolved -Leaf) -like 'bifrost-ad-check-*') { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
