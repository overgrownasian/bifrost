[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit
)
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PackageDirectory 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.application -ne 'Bifrost' -or $manifest.commit -cne $ExpectedCommit) { throw 'Package identity does not match the selected CI build.' }
$archive = Join-Path $PackageDirectory 'bifrost.zip'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $manifest.sha256) { throw 'Package checksum does not match its manifest.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $names = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
    if ($names -notcontains 'Bifrost.dll' -or $names -notcontains 'web.config' -or $names -notcontains 'appsettings.json') { throw 'Package is missing required IIS application files.' }
    foreach ($name in $names) {
        if ($name.StartsWith('/') -or $name.Contains(':') -or ($name.Split('/') -contains '..') -or
            $name -match '(^|/)(App_Data|\.git|data-protection-keys|blocklists)(/|$)|(^|/)(ip-blocklist\.txt|managed-ip-blocklist\.json)$|(^|/)\.env($|\.)|(^|/)(secrets|iis.settings|appsettings\.(Local|Production|Development))\.json$|\.(db(-wal|-shm)?|sqlite\d*|pfx|p12|pem|publishsettings)$') {
            throw 'Package contains an unsafe path, server data, or local configuration.'
        }
    }
    $settingsEntry = $zip.GetEntry('appsettings.json')
    $reader = New-Object IO.StreamReader($settingsEntry.Open())
    try { $settings = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    foreach ($section in 'AzureAd','Adlumin','IpInfo','AbuseIpDb','MicrosoftGraph','GoogleAuthentication') {
        foreach ($key in 'ApiKey','ClientSecret','TenantId','ClientId') {
            if ($settings.$section.$key) { throw 'Published default settings contain deployment-specific credentials or identifiers.' }
        }
    }
} finally { $zip.Dispose() }
Write-Output "Verified Bifrost package for $ExpectedCommit"
