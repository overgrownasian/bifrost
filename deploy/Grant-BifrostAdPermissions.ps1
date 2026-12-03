#requires -Version 5.1
<#
.SYNOPSIS
Delegate Bifrost's AD remediation permissions to a gMSA on one user OU.
.DESCRIPTION
Run in Windows PowerShell 5.1 with the ActiveDirectory module as an operator
authorized to change the selected OU's permissions. Prompts for missing values.
Adds descendant-user grants only; preserves existing permissions and inheritance.
Does not reset passwords, enable remediation, or configure the IIS identity.
.EXAMPLE
.\Grant-BifrostAdPermissions.ps1 -WhatIf
.EXAMPLE
.\Grant-BifrostAdPermissions.ps1 -GmsaAccount 'gMSA_Bifrost$' -OrganizationalUnit 'OU=Staff,DC=graniteschools,DC=org'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param([string]$GmsaAccount, [string]$OrganizationalUnit, [string]$Server)
$ErrorActionPreference = 'Stop'

function New-BifrostAdRules([Security.Principal.SecurityIdentifier]$Sid) {
    # Fixed Microsoft AD schema IDs and Reset Password extended right; no localized names.
    $userClass = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
    foreach ($grant in @(
        @{ Rights='ReadProperty'; Object=[guid]::Empty },
        @{ Rights='ExtendedRight'; Object=[guid]'00299570-246d-11d0-a768-00aa006e0529' },
        @{ Rights='WriteProperty'; Object=[guid]'bf967a0a-0de6-11d0-a285-00aa003049e2' },
        @{ Rights='WriteProperty'; Object=[guid]'bf967a68-0de6-11d0-a285-00aa003049e2' }
    )) {
        [DirectoryServices.ActiveDirectoryAccessRule]::new($Sid, [DirectoryServices.ActiveDirectoryRights]$grant.Rights,
            [Security.AccessControl.AccessControlType]::Allow, $grant.Object,
            [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $userClass)
    }
}
function Test-BifrostAdRule($Acl, $Rule) {
    foreach ($existing in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($existing.IdentityReference.Value -eq $Rule.IdentityReference.Value -and
            $existing.AccessControlType -eq $Rule.AccessControlType -and
            ($existing.ActiveDirectoryRights -band $Rule.ActiveDirectoryRights) -eq $Rule.ActiveDirectoryRights -and
            $existing.ObjectType -eq $Rule.ObjectType -and $existing.InheritedObjectType -eq $Rule.InheritedObjectType -and
            $existing.InheritanceType -eq $Rule.InheritanceType) { return $true }
    }
    return $false
}
function Open-BifrostAdOu([string]$Server, [guid]$ObjectGuid) {
    # Bind by resolved GUID on the same DC; only retrieve/write the DACL, never owner or SACL.
    $entry = [DirectoryServices.DirectoryEntry]::new("LDAP://$Server/<GUID=$($ObjectGuid.ToString('D'))>")
    $entry.AuthenticationType = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing'
    $entry.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
    return $entry
}
function Invoke-BifrostAdDelegation {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
    param([string]$GmsaAccount, [string]$OrganizationalUnit, [string]$Server)
    if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run in Windows PowerShell 5.1 (powershell.exe), with the RSAT ActiveDirectory module.' }
    if (-not $GmsaAccount) {
        $GmsaAccount = (Read-Host 'gMSA account [gMSA_Bifrost$]').Trim()
        if (-not $GmsaAccount) { $GmsaAccount = 'gMSA_Bifrost$' }
    }
    if (-not $OrganizationalUnit) { $OrganizationalUnit = Read-Host 'User OU distinguished name (example: OU=Staff,DC=graniteschools,DC=org)' }
    $GmsaAccount = $GmsaAccount.Trim(); $OrganizationalUnit = $OrganizationalUnit.Trim()
    if ($GmsaAccount -notmatch '^(?:[a-zA-Z0-9_.-]+\\)?[a-zA-Z0-9_.-]+\$$') { throw 'Enter a gMSA name ending in $, optionally prefixed with DOMAIN\.' }
    if ($OrganizationalUnit -notmatch '^OU=.+,DC=.+,DC=.+' -or $OrganizationalUnit -match '[\x00-\x1f\x7f]') { throw 'Enter a complete OU distinguished name. Domain roots and CN containers are not allowed.' }
    if (-not $Server) { $Server = (Read-Host 'Domain controller DNS name (Enter to discover)').Trim() }
    if ($Server -and [uri]::CheckHostName($Server) -ne [UriHostNameType]::Dns) { throw 'Enter a domain controller DNS hostname, without a URL or port.' }
    Import-Module ActiveDirectory -ErrorAction Stop
    $connection = @{}
    if ($Server) { $connection.Server = $Server }
    $rootDse = Get-ADRootDSE @connection -ErrorAction Stop
    $dc = [string]$rootDse.dnsHostName
    if ([uri]::CheckHostName($dc) -ne [UriHostNameType]::Dns) { throw 'AD did not resolve a domain controller DNS hostname.' }
    $domain = Get-ADDomain -Server $dc -ErrorAction Stop
    $parts = $GmsaAccount.Split('\')
    if ($parts.Count -eq 2 -and $parts[0] -ine $domain.NetBIOSName -and $parts[0] -ine $domain.DNSRoot) { throw 'The gMSA domain does not match the selected domain controller.' }
    $gmsa = Get-ADServiceAccount -Identity $parts[-1] -Server $dc -ErrorAction Stop
    if ($gmsa.ObjectClass -ne 'msDS-GroupManagedServiceAccount' -or $gmsa.SamAccountName -ine $parts[-1]) { throw 'The selected account is not the requested group managed service account.' }
    $ou = Get-ADOrganizationalUnit -Identity $OrganizationalUnit -Server $dc -ErrorAction Stop
    if ($ou.ObjectClass -ne 'organizationalUnit' -or [guid]$ou.ObjectGUID -eq [guid]::Empty) { throw 'The selected directory object is not an OU.' }
    $sid = [Security.Principal.SecurityIdentifier]$gmsa.SID
    $rules = @(New-BifrostAdRules $sid)
    $account = "$($domain.NetBIOSName)\$($gmsa.SamAccountName)"
    Write-Host "`nAD delegation: $account ($sid)" -ForegroundColor Cyan
    Write-Host "OU: $($ou.DistinguishedName) | Domain controller: $dc"
    Write-Host 'Applies to descendant User objects, including nested OUs:'
    Write-Host '  Read user properties; Reset Password; write pwdLastSet; write userAccountControl.'
    Write-Host 'Existing grants/denials and inheritance are preserved. Protected or inheritance-blocked users may not receive these permissions.'
    $entry = Open-BifrostAdOu $dc $ou.ObjectGUID
    try {
        $entry.RefreshCache(@('ntSecurityDescriptor'))
        $acl = $entry.ObjectSecurity
        if (-not $acl.AreAccessRulesCanonical) { throw 'The OU DACL is not canonical. Have an AD administrator review it before delegation.' }
        $missing = @($rules | Where-Object { -not (Test-BifrostAdRule $acl $_) })
        if ($missing.Count -eq 0) { Write-Host 'All requested grants are already present. No changes needed.' -ForegroundColor Green }
        elseif ($PSCmdlet.ShouldProcess("$($ou.DistinguishedName) on $dc", "Grant $account read user properties, reset passwords, write pwdLastSet and userAccountControl on descendant users")) {
            # Refresh after the confirmation prompt so edits made while reviewing are retained.
            $entry.RefreshCache(@('ntSecurityDescriptor'))
            $acl = $entry.ObjectSecurity
            if (-not $acl.AreAccessRulesCanonical) { throw 'The OU DACL changed and is not canonical. No grants were applied.' }
            $missing = @($rules | Where-Object { -not (Test-BifrostAdRule $acl $_) })
            if ($missing.Count) {
                foreach ($rule in $missing) { $acl.AddAccessRule($rule) }
                $entry.ObjectSecurity = $acl
                $entry.CommitChanges()
            }
            $entry.RefreshCache(@('ntSecurityDescriptor'))
            $verified = $entry.ObjectSecurity
            if (@($rules | Where-Object { -not (Test-BifrostAdRule $verified $_) }).Count) { throw 'AD did not confirm all requested grants. Review the OU permissions before retrying.' }
            Write-Host 'Delegation saved and verified on the selected DC.' -ForegroundColor Green
        } else { Write-Host 'No AD permissions changed.'; return }
    } finally { $entry.Dispose() }
    Write-Host "IIS app-pool identity: $account (empty password). Verify effective access using a test user."
    Write-Host 'Set these values in the protected server JSON; this script does not enable remediation:'
    @{ BifrostInstaller=@{ GmsaAccount=$account }; Remediation=@{ ActiveDirectory=@{ Server=$dc; SearchBase=[string]$ou.DistinguishedName } } } | ConvertTo-Json -Depth 4 | Write-Host
}

# Dot-sourcing loads helpers for the installer/tests without contacting AD.
if ($MyInvocation.InvocationName -ne '.') { Invoke-BifrostAdDelegation @PSBoundParameters }
