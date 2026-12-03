# Runs under the Bifrost worker identity (prefer a gMSA). No credentials or passwords are passed in arguments.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$mutationStarted = $false
function Escape-Ldap([string]$Value) {
    $Value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace([string][char]0,'\00')
}
function Reply($Account, [string]$Status, [string]$Message, $PasswordChangedAt = $null) {
    @{ account=$Account; status=$Status; message=$Message; passwordChangedAt=$PasswordChangedAt } | ConvertTo-Json -Depth 5 -Compress
}
try {
    $raw = [Console]::In.ReadToEnd()
    if ($raw.Length -gt 8192) { throw 'Invalid input' }
    $request = $raw | ConvertFrom-Json
    $raw = $null
    if ($request.action -notin @('Read','ResetPassword','Disable','Enable') -or
        [string]::IsNullOrWhiteSpace($request.login) -or $request.login.Length -gt 254 -or
        [string]::IsNullOrWhiteSpace($request.searchBase) -or [Uri]::CheckHostName($request.server) -ne 'Dns') { throw 'Invalid input' }
    try { Import-Module ActiveDirectory -ErrorAction Stop }
    catch { Reply $null 'Blocked' 'The ActiveDirectory PowerShell module could not be loaded. Install the RSAT AD tools for Windows PowerShell 5.1 and check execution policy.'; exit 0 }
    $login = [string]$request.login
    if ($login.Contains('\')) {
        $parts = $login.Split('\')
        $domain = Get-ADDomain -Server $request.server
        if ($parts.Count -ne 2 -or ($parts[0] -ine $domain.NetBIOSName -and $parts[0] -ine $domain.DNSRoot)) { throw 'Different domain' }
        $login = $parts[1]
    }
    $property = if ($login.Contains('@')) { 'userPrincipalName' } else { 'sAMAccountName' }
    $value = Escape-Ldap $login
    $users = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)($property=$value))" -SearchBase $request.searchBase -Server $request.server -ResultSetSize 2 -Properties Enabled,PasswordLastSet,pwdLastSet,adminCount,userPrincipalName,objectSid)
    if ($users.Count -eq 0) { Reply $null 'NotFound' 'No AD user was found in the configured search base.'; exit 0 }
    if ($users.Count -ne 1) { Reply $null 'Blocked' 'No unique AD user was found in the configured search base.'; exit 0 }
    $user = $users[0]
    if ([string]::IsNullOrWhiteSpace($user.UserPrincipalName)) { Reply $null 'Blocked' 'This AD user has no UPN. Configure an unambiguous account identity before remediation.'; exit 0 }
    if ($user.adminCount -eq 1) { Reply $null 'Blocked' 'Protected AD accounts are excluded from Bifrost remediation.'; exit 0 }
    $id = $user.ObjectGUID.ToString('D')
    if ($request.action -ne 'Read') {
        if ($request.id -ne $id -or $request.login -ine $user.UserPrincipalName -or
            [string]::IsNullOrWhiteSpace($request.sid) -or $request.sid -cne $user.SID.Value) { throw 'Identity changed' }
        if ($request.action -eq 'ResetPassword') {
            $password = [string]$request.password
            if ($password.Length -lt 16 -or $password.Length -gt 128 -or $password -match '[\x00-\x1f\x7f]') { throw 'Invalid password' }
            $secure = ConvertTo-SecureString $password -AsPlainText -Force
            $password = $null; $request.password = $null
            $mutationStarted = $true
            try { Set-ADAccountPassword -Identity $user.ObjectGUID -Server $request.server -Reset -NewPassword $secure -Confirm:$false }
            finally { $secure.Dispose() }
            # A failure setting change-at-logon must not hide a password reset that already succeeded.
            $resetAt = (Get-ADUser -Identity $user.ObjectGUID -Server $request.server -Properties PasswordLastSet).PasswordLastSet
            $resetStamp = if ($resetAt -and ($null -eq $user.PasswordLastSet -or $resetAt -gt $user.PasswordLastSet)) { $resetAt.ToUniversalTime().ToString('o') } else { $null }
            try { Set-ADUser -Identity $user.ObjectGUID -Server $request.server -ChangePasswordAtLogon $true -Confirm:$false }
            catch { Reply $null 'Partial' 'The password was reset, but AD did not confirm change-at-next-logon. Check the account policy; do not repeat the reset automatically.' $resetStamp; exit 0 }
            Reply $null 'Succeeded' 'AD accepted the password reset and requires a change at next logon. Entra password synchronization is pending; existing Kerberos tickets are unaffected.' $resetStamp
            exit 0
        }
        $mutationStarted = $true
        if ($request.action -eq 'Disable') { Disable-ADAccount -Identity $user.ObjectGUID -Server $request.server -Confirm:$false }
        else { Enable-ADAccount -Identity $user.ObjectGUID -Server $request.server -Confirm:$false }
        $user = Get-ADUser -Identity $user.ObjectGUID -Server $request.server -Properties Enabled,PasswordLastSet,pwdLastSet,userPrincipalName,objectSid
        if ($user.Enabled -ne ($request.action -eq 'Enable')) { Reply $null 'Unknown' 'AD accepted the request but did not confirm the expected account state.'; exit 0 }
        Reply $null 'Succeeded' 'Account state verified on the configured domain controller. Replication and existing Kerberos tickets may delay enforcement elsewhere.'
        exit 0
    }
    $changed = if ($user.PasswordLastSet) { $user.PasswordLastSet.ToUniversalTime().ToString('o') } else { $null }
    $account = @{ provider='Active Directory'; id=$id; login=$user.UserPrincipalName; name=$user.Name; enabled=[bool]$user.Enabled; passwordChangedAt=$changed; synced=$false; sid=$user.SID.Value; distinguishedName=$user.DistinguishedName; accountType='AD user' }
    Reply $account 'Read' $(if ([long]$user.pwdLastSet -eq 0) { 'Password change required at next logon; AD does not expose the previous reset date in pwdLastSet.' } else { 'Current state from the configured domain controller.' })
} catch {
    Reply $null $(if ($mutationStarted) { 'Unknown' } else { 'Blocked' }) $(if ($mutationStarted) { 'AD did not confirm completion. Check AD before retrying; the operation may have taken effect.' } else { 'AD lookup or validation failed. Check the Windows process identity permissions, account identity, domain controller and search base.' })
}
