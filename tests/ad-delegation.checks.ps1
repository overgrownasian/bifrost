# Run with Windows PowerShell 5.1. AD discovery/binding is simulated; no AD writes.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../deploy/Grant-BifrostAdPermissions.ps1'
$tokens=$null; $errors=$null
$null = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'AD delegation script does not parse.' }
. $source
$script:checks=0
function Check([bool]$Ok, [string]$Message) { if (-not $Ok) { throw "FAILED: $Message" }; $script:checks++; Write-Output "PASS $Message" }
function Throws([scriptblock]$Body, [string]$Message) { $failed=$false; try { & $Body | Out-Null } catch { $failed=$true }; Check $failed $Message }
$sid = [Security.Principal.SecurityIdentifier]'S-1-5-21-111-222-333-1234'
$other = [Security.Principal.SecurityIdentifier]'S-1-5-21-111-222-333-5678'
$rules = @(New-BifrostAdRules $sid)
Check ($rules.Count -eq 4 -and @($rules | Where-Object { $_.IdentityReference -ne $sid -or $_.AccessControlType -ne 'Allow' -or
    $_.InheritanceType -ne 'Descendents' -or $_.InheritedObjectType -ne [guid]'bf967aba-0de6-11d0-a285-00aa003049e2' }).Count -eq 0) 'all four grants apply only to descendant user objects and the requested SID'
Check (@($rules | Where-Object { $_.ActiveDirectoryRights -eq 'ExtendedRight' -and $_.ObjectType -eq [guid]'00299570-246d-11d0-a768-00aa006e0529' }).Count -eq 1) 'password reset uses the Reset Password extended right'
Check (@($rules | Where-Object { $_.ActiveDirectoryRights -eq 'WriteProperty' -and $_.ObjectType -in @([guid]'bf967a0a-0de6-11d0-a285-00aa003049e2',[guid]'bf967a68-0de6-11d0-a285-00aa003049e2') }).Count -eq 2) 'attribute writes are limited to pwdLastSet and userAccountControl'
Check (@($rules | Where-Object { $_.ActiveDirectoryRights -eq 'ReadProperty' -and $_.ObjectType -eq [guid]::Empty }).Count -eq 1) 'remaining grant reads user properties without broad write permissions'

# Real .NET security descriptors exercise preservation, merging and idempotence.
function Copy-Acl($Acl) {
    $copy = [DirectoryServices.ActiveDirectorySecurity]::new()
    $copy.SetSecurityDescriptorBinaryForm($Acl.GetSecurityDescriptorBinaryForm())
    return $copy
}
function Reset-State {
    $script:stored = [DirectoryServices.ActiveDirectorySecurity]::new()
    $script:stored.SetAccessRuleProtection($true, $false)
    $script:stored.SetOwner($other)
    $script:stored.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($other,'GenericRead','Allow'))
    $script:stored.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($sid,'Delete','Deny'))
    $script:before = $script:stored.GetSecurityDescriptorSddlForm('All')
    $script:commits=0; $script:opens=0; $script:disposed=0; $script:reads=0
    $script:rejectWrite=$false; $script:dropWrite=$false; $script:concurrent=$false
    $script:accountClass='msDS-GroupManagedServiceAccount'; $script:ouClass='organizationalUnit'
    $script:prompts = [Collections.Generic.Queue[string]]::new()
}
function Import-Module { param($Name, $ErrorAction) if ($Name -ne 'ActiveDirectory') { throw 'Unexpected module' } }
function Read-Host { param($Prompt) if (-not $script:prompts.Count) { throw "Unexpected prompt: $Prompt" }; return $script:prompts.Dequeue() }
function Get-ADRootDSE { param($Server, $ErrorAction) return @{dnsHostName='dc.example.org'} }
function Get-ADDomain { param($Server, $ErrorAction) if ($Server -ne 'dc.example.org') { throw 'Wrong DC' }; return @{NetBIOSName='EXAMPLE';DNSRoot='example.org'} }
function Get-ADServiceAccount {
    param($Identity, $Server, $ErrorAction)
    if ($Identity -ne 'gMSA_Bifrost$' -or $Server -ne 'dc.example.org') { throw 'Unexpected gMSA lookup' }
    return @{ObjectClass=$script:accountClass;SamAccountName='gMSA_Bifrost$';SID=$sid}
}
function Get-ADOrganizationalUnit {
    param($Identity, $Server, $ErrorAction)
    if ($Identity -ne 'OU=Staff,DC=example,DC=org' -or $Server -ne 'dc.example.org') { throw 'OU not found' }
    return @{ObjectClass=$script:ouClass;ObjectGUID=[guid]'11111111-2222-3333-4444-555555555555';DistinguishedName=$Identity}
}
function Open-BifrostAdOu {
    param($Server, $ObjectGuid)
    if ($Server -ne 'dc.example.org' -or $ObjectGuid -ne [guid]'11111111-2222-3333-4444-555555555555') { throw 'OU must be bound by resolved GUID on the same DC' }
    $script:opens++
    $entry = [pscustomobject]@{ ObjectSecurity=(Copy-Acl $script:stored) }
    $entry | Add-Member ScriptMethod RefreshCache {
        param($Properties)
        if ($Properties.Count -ne 1 -or $Properties[0] -ne 'ntSecurityDescriptor') { throw 'Unexpected attributes read' }
        $script:reads++
        if ($script:concurrent -and $script:reads -eq 2) {
            $script:stored.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($other,'ListChildren','Allow',[DirectoryServices.ActiveDirectorySecurityInheritance]::All))
        }
        $this.ObjectSecurity = Copy-Acl $script:stored
    }
    $entry | Add-Member ScriptMethod CommitChanges {
        if ($script:rejectWrite) { throw 'Access denied' }
        $script:commits++
        if (-not $script:dropWrite) { $script:stored = Copy-Acl $this.ObjectSecurity }
    }
    $entry | Add-Member ScriptMethod Dispose { $script:disposed++ }
    return $entry
}
$params = @{GmsaAccount='EXAMPLE\gMSA_Bifrost$';OrganizationalUnit='OU=Staff,DC=example,DC=org';Server='dc.example.org'}
Reset-State
Invoke-BifrostAdDelegation @params -WhatIf
Check ($script:commits -eq 0 -and $script:stored.GetSecurityDescriptorSddlForm('All') -eq $script:before -and $script:disposed -eq 1) 'WhatIf previews without changing any permissions and disposes the binding'
Invoke-BifrostAdDelegation @params -Confirm:$false
Check ($script:commits -eq 1 -and @($rules | Where-Object { -not (Test-BifrostAdRule $script:stored $_) }).Count -eq 0) 'confirmed run saves and reads back all required grants'
Check ($script:stored.AreAccessRulesProtected -and $script:stored.GetOwner([Security.Principal.SecurityIdentifier]) -eq $other -and
    @($script:stored.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $other -or $_.AccessControlType -eq 'Deny' }).Count -eq 2) 'existing unrelated grant, denial, owner and inheritance protection survive delegation'
$after = $script:stored.GetSecurityDescriptorSddlForm('All')
Invoke-BifrostAdDelegation @params -Confirm:$false
Check ($script:commits -eq 1 -and $script:stored.GetSecurityDescriptorSddlForm('All') -eq $after) 'rerun adds no duplicate grants and performs no write'
Reset-State
$script:concurrent=$true
Invoke-BifrostAdDelegation @params -Confirm:$false
Check (@($script:stored.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $other -and $_.InheritanceType -eq 'All' }).Count -eq 1) 'permissions changed during confirmation are refreshed and preserved'
Reset-State
$script:rejectWrite=$true
Throws { Invoke-BifrostAdDelegation @params -Confirm:$false } 'permission denial is surfaced instead of reporting successful delegation'
Check ($script:commits -eq 0 -and $script:disposed -eq 1) 'failed write is not retried and releases the binding'
Reset-State
$script:dropWrite=$true
Throws { Invoke-BifrostAdDelegation @params -Confirm:$false } 'failed readback verification cannot report success'
Reset-State
foreach ($invalid in @(
    @{GmsaAccount='EXAMPLE\ordinary-user'}, @{GmsaAccount='OTHER\gMSA_Bifrost$'},
    @{OrganizationalUnit='DC=example,DC=org'}, @{OrganizationalUnit='CN=Users,DC=example,DC=org'},
    @{OrganizationalUnit='OU=Missing,DC=example,DC=org'}, @{Server='ldap://dc.example.org/path'}
)) {
    $attempt=$params.Clone(); foreach ($key in $invalid.Keys) { $attempt[$key]=$invalid[$key] }
    Throws { Invoke-BifrostAdDelegation @attempt -Confirm:$false } 'invalid identity/domain/OU/server fails before a directory write'
}
$script:accountClass='msDS-ManagedServiceAccount'
Throws { Invoke-BifrostAdDelegation @params -Confirm:$false } 'a standalone MSA cannot masquerade as a gMSA'
$script:accountClass='msDS-GroupManagedServiceAccount'; $script:ouClass='container'
Throws { Invoke-BifrostAdDelegation @params -Confirm:$false } 'resolved object must be an organizational unit'
Check ($script:commits -eq 0 -and $script:opens -eq 0) 'all invalid targets are rejected before LDAP binding'
Reset-State
foreach ($reply in @('','OU=Staff,DC=example,DC=org','')) { $script:prompts.Enqueue($reply) }
Invoke-BifrostAdDelegation -Confirm:$false
Check ($script:prompts.Count -eq 0 -and $script:commits -eq 1) 'interactive defaults use gMSA_Bifrost$, the supplied OU and discovered DC'
Write-Output "$script:checks AD delegation checks passed."
