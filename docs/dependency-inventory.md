# Dependency inventory and security maintenance

Inventory date: **November 16, 2026 (America/Denver)**.
Application baseline: commit `31a6af78c7a75b276c1445560746cbc185c04d70`.
Verified release: [CI run 43950285696](https://github.com/overgrownasian/bifrost/actions/runs/43950285696),
artifact `bifrost-iis-31a6af78c7a75b276c1445560746cbc185c04d70`.

This inventory covers the repository and that published IIS package. It does not
establish what is currently installed or loaded on the production IIS server.
Refresh it whenever dependencies or deployment infrastructure change.

### Remediation addition — November 25, 2026

Optional user remediation adds a runtime dependency on **Windows PowerShell 5.1 and the RSAT ActiveDirectory module** on the IIS host when on-premises AD support is used. Patch these through Windows/RSAT servicing along with the domain controllers' AD Web Services. The worker can run as a gMSA with OU-scoped delegated rights. Microsoft Graph and Google Admin SDK Directory API add privileged external-service dependencies; their permission and key rotation requirements are in [user remediation setup](user-remediation.md).

No NuGet or browser-library packages were added for remediation. Its audit database uses the existing Microsoft.Data.Sqlite dependency. This addition does not refresh the older vulnerability scan or production-host findings below.

## What needs patching

| Layer | What Bifrost uses | Where a fix is applied |
| --- | --- | --- |
| Application | ASP.NET Core Razor Pages, C#, local CSS and JavaScript | Change source/packages, test, build a new IIS package, deploy |
| Authentication | Microsoft.Identity.Web, MSAL, IdentityModel, OpenID Connect and cookies | Update the NuGet dependency chain and deploy; also patch ASP.NET Core |
| Evidence database | Microsoft.Data.Sqlite, SQLitePCLRaw and bundled native SQLite | Update packages and deploy the new native library; back up the evidence locker |
| Server | Windows Server, IIS, HTTP.sys, Schannel, .NET/ASP.NET Core and ASP.NET Core Module V2 | Patch the server and Hosting Bundle; coordinate restarts |
| Build and deployment | .NET SDK, Node.js tests, PowerShell, GitHub Actions and optional self-hosted runner | Update toolchain/workflow pins and runner software |
| External services and feeds | Adlumin, Entra, Microsoft Graph, Google, IPinfo, AbuseIPDB and IP intelligence feeds | Monitor provider changes, credentials, permissions and feed integrity |

Bifrost is **framework-dependent**: its release includes application libraries,
but relies on the server's installed .NET runtime. Updating Bifrost's ZIP does not
by itself patch the host runtime, Windows or IIS. Conversely, patching the server
does not replace the SQLite DLL shipped inside a Bifrost release.
See Microsoft's [publishing modes](https://learn.microsoft.com/en-us/dotnet/core/deploying/)
and [Hosting Bundle guidance](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/hosting-bundle?view=aspnetcore-10.0).

## Current checks and gaps

| Check | Observed result |
| --- | --- |
| NuGet vulnerability query, including transitive dependencies in both projects | No known vulnerable packages reported by nuget.org on the inventory date |
| Resolved NuGet graph | 36 application packages: 2 direct and 34 transitive |
| Test dependencies | 37 additional package/version pairs; 73 distinct pairs across the solution |
| Published application manifest | 35 NuGet packages referenced by `Bifrost.deps.json`; versions agree with the local application graph |
| Bundled SQLite | Windows x64 engine **3.53.3**, verified against the release binary |
| NuGet Audit effective settings | Enabled; mode `all`; minimum severity `low`; no audit suppressions found |
| CI vulnerability enforcement | Audit warnings are not explicitly promoted to errors; a green build alone is not a vulnerability clearance |
| Dependabot version updates | NuGet and GitHub Actions updates configured weekly in `.github/dependabot.yml` |
| Dependabot security alerts | **Disabled**, confirmed by the repository API |
| Dependabot automatic security-fix PRs | **Disabled**, confirmed by the repository API |
| Dependency locking / release SBOM | No committed NuGet lock files or formal SPDX/CycloneDX SBOM generation |
| Production host versions | Not inspected |

The NuGet result covers known advisories associated with package versions. It
does not assess all native SQLite CVEs, host software, build tools, upstream
services, application bugs or exploitation prerequisites. The raw query used
`https://api.nuget.org/v3/index.json`.

**Priority:** enable Dependabot security alerts and security updates in the
repository's security settings, then review notifications and update PRs.
Weekly version-update configuration does not establish that these separate
security features are enabled. GitHub's [Dependabot alerts documentation](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts)
also describes detection limitations.

## Application packages

The complete [NuGet inventory CSV](dependency-inventory.csv) includes all 73
distinct package/version pairs, direct/transitive relationships for both projects,
immediate parent packages, release-manifest presence, declared licenses, NuGet
links and package URLs (`pkg:nuget/...`) for matching advisories.

The table below is the application restore graph from
`src/Bifrost/Bifrost.csproj` and its resolved `obj/project.assets.json`.

| Package | Resolved version | Relationship |
| --- | --- | --- |
| Azure.Core | 1.50.0 | Transitive |
| Azure.Identity | 1.17.2 | Transitive |
| Azure.Security.KeyVault.Certificates | 4.6.0 | Transitive |
| Azure.Security.KeyVault.Secrets | 4.6.0 | Transitive |
| Microsoft.AspNetCore.Authentication.JwtBearer | 10.0.13 | Transitive |
| Microsoft.AspNetCore.Authentication.OpenIdConnect | 10.0.13 | Transitive |
| Microsoft.Bcl.AsyncInterfaces | 8.0.0 | Transitive |
| Microsoft.Bcl.Cryptography | 10.0.2 | Transitive |
| Microsoft.Data.Sqlite | 10.0.15 | Direct |
| Microsoft.Data.Sqlite.Core | 10.0.15 | Transitive |
| Microsoft.Identity.Abstractions | 12.7.0 | Transitive |
| Microsoft.Identity.Client | 4.90.1 | Transitive |
| Microsoft.Identity.Client.Extensions.Msal | 4.83.1 | Transitive |
| Microsoft.Identity.Web | 4.18.0 | Direct |
| Microsoft.Identity.Web.Certificate | 4.18.0 | Transitive |
| Microsoft.Identity.Web.Certificateless | 4.18.0 | Transitive |
| Microsoft.Identity.Web.Diagnostics | 4.18.0 | Transitive |
| Microsoft.Identity.Web.TokenAcquisition | 4.18.0 | Transitive |
| Microsoft.Identity.Web.TokenCache | 4.18.0 | Transitive |
| Microsoft.IdentityModel.Abstractions | 8.23.0 | Transitive |
| Microsoft.IdentityModel.JsonWebTokens | 8.23.0 | Transitive |
| Microsoft.IdentityModel.Logging | 8.23.0 | Transitive |
| Microsoft.IdentityModel.LoggingExtensions | 8.23.0 | Transitive |
| Microsoft.IdentityModel.Protocols | 8.23.0 | Transitive |
| Microsoft.IdentityModel.Protocols.OpenIdConnect | 8.23.0 | Transitive |
| Microsoft.IdentityModel.Tokens | 8.23.0 | Transitive |
| Microsoft.IdentityModel.Validators | 8.23.0 | Transitive |
| SQLitePCLRaw.bundle_e_sqlite3 | 2.1.13 | Transitive |
| SQLitePCLRaw.core | 2.1.13 | Transitive |
| SQLitePCLRaw.lib.e_sqlite3 | 2.1.13 | Transitive |
| SQLitePCLRaw.provider.e_sqlite3 | 2.1.13 | Transitive |
| System.ClientModel | 1.8.0 | Transitive |
| System.IdentityModel.Tokens.Jwt | 8.23.0 | Transitive |
| System.Memory.Data | 8.0.1 | Transitive |
| System.Security.Cryptography.Pkcs | 10.0.13 | Transitive |
| System.Security.Cryptography.ProtectedData | 4.5.0 | Transitive |

`System.Security.Cryptography.Pkcs/10.0.13` is in the resolved graph but absent
from this release's package manifest. Preserve that distinction when matching
scanner results; the server's shared framework must also be inventoried.
Manifest presence is not proof that every feature in a package is used.

The Azure Key Vault libraries arrive through the identity dependency chain.
Their presence does not mean this deployment stores its secrets in Key Vault.
The current IIS setup reads access-restricted server JSON; ASP.NET Core Data
Protection keys use Windows DPAPI.

The test project directly references `Microsoft.AspNetCore.Mvc.Testing 10.0.15`.
Its additional packages include TestHost, Microsoft.Extensions hosting,
configuration, logging, caching and dependency injection, plus cryptography.
The CSV's **Test only** label describes NuGet package graph membership, not
whether related functionality exists in ASP.NET Core's production shared
framework. Tests use a custom executable and Node's built-in assertions; there
are no xUnit, NUnit, Jest or browser-driver packages in this repository.

Declared NuGet package licenses are MIT or Apache-2.0, recorded per package in
the CSV. Native SQLite has its own upstream licensing; package metadata is not
a complete third-party notices audit.

## Native SQLite: track the engine, not just the wrapper

The chain is:

```text
Microsoft.Data.Sqlite 10.0.15
  -> Microsoft.Data.Sqlite.Core 10.0.15 (managed database access)
  -> SQLitePCLRaw.core 2.1.13
  -> SQLitePCLRaw.bundle_e_sqlite3 2.1.13
     -> SQLitePCLRaw.provider.e_sqlite3 2.1.13
     -> SQLitePCLRaw.lib.e_sqlite3 2.1.13
        -> e_sqlite3.dll, SQLite engine 3.53.3 (Windows x64)
```

The engine version was read through `sqlite3_libversion()`, and its binary hash
matches the DLL in the verified CI artifact:

```text
runtimes/win-x64/native/e_sqlite3.dll
SHA-256: b7385d722c83fb52142a00477a726723745916d22a555711ee89834c1111fb2e
sqlite3_sourceid():
2026-06-26 20:14:12 d4c0e51e4aeb96955b99185ab9cde75c339e2c29c3f3f12428d364a10d782c62
```

Windows DLL file-version metadata is blank for this binary, so it is not a
reliable engine-version check. Other platform assets can exist in the package;
the version observation above is specifically for the Windows x64 DLL used by
the intended IIS deployment.

Bifrost uses SQLite for `evidence-locker/locker.db`, through parameterized
commands in its own service. It does not require a separate SQLite server or SQL
Server installation. Updating an unrelated `sqlite3.exe` or Windows'
`winsqlite3.dll` will not replace this bundled library.

Monitor [SQLite advisories](https://www.sqlite.org/cves.html) and the
[SQLitePCLRaw project](https://github.com/ericsink/SQLitePCL.raw).
Check each advisory's affected engine versions and prerequisites. Upgrade the
appropriate NuGet chain, rebuild and verify the resulting native engine version.
Take a consistent evidence-locker backup before deployment.

## Server and toolchain inventory

| Component | Repository requirement / observed value | Maintenance responsibility |
| --- | --- | --- |
| Windows Server and IIS | Installer supports Windows Server 2019 or later; production OS build unknown | Server administrator: supported OS, cumulative/security updates, IIS modules |
| .NET and ASP.NET Core runtime | Target `net10.0`; development has 10.0.15 installed; production unknown | Server administrator: current supported .NET 10 Hosting Bundle |
| ASP.NET Core Module V2 (ANCM) | Required IIS module; production file version unknown | Hosting Bundle update; verify `aspnetcorev2.dll` |
| .NET SDK and compiler/MSBuild/NuGet | `global.json`: **10.0.404**, `rollForward=latestPatch` | Developer/CI maintainer: update SDK pin and review build changes |
| Node.js for JavaScript tests | CI requests major **22**; local observation **26.13.1** | CI/developer maintainer; not required to run Bifrost on IIS |
| PowerShell | Installer/deployment use Windows PowerShell **5.1**; local development **7.6.9**; CI also uses `pwsh` | Windows updates for 5.1; update PowerShell 7 where installed |
| GitHub hosted runner | `windows-latest`, a moving image | GitHub provides image updates; retain run logs for actual image/tool versions |
| Self-hosted deployment runner | Optional Windows x64 runner labelled `bifrost-iis`; installed version unknown | Server/CI administrator updates runner, Git, PowerShell and OS |
| Browser | Current supported Edge/Chrome or another tested browser | Endpoint management patches browser, OS fonts and TLS stack |

The .NET 10 support policy currently lists **November 14, 2028** as end of
support, with **10.0.15** the November 10, 2026 patch. Recheck the
[Microsoft support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core)
at each maintenance cycle; these are dated observations.

The installer detects whether a suitable .NET 10 runtime and ANCM are present.
It is **not a continuous patch updater**: rerunning it on a server with an older
but otherwise valid 10.0.x installation does not guarantee an upgrade to the
latest patch. Maintain the Hosting Bundle through the server patch process.
Its installation/repair path obtains Microsoft's release metadata and verifies
the installer checksum and publisher.

Shared-framework components such as Razor, Kestrel, cookie authentication,
antiforgery, Data Protection, System.Text.Json, HttpClient and cryptography are
not all represented as separate rows in the NuGet CSV. Include .NET/ASP.NET
Core, HTTP.sys and Windows cryptography/TLS advisories in patch monitoring.
Coordinate Hosting Bundle/IIS/OS restarts with owners of the other IIS sites.

## GitHub Actions and build plugins

These are build/deployment actions, not plugins running inside Bifrost.
All are pinned to complete commit IDs in `.github/workflows/`.

| Action | Workflow version label | Exact pin | Action's own runtime |
| --- | --- | --- | --- |
| actions/checkout | v4 | `11d5960a326750d5838078e36cf38b85af677262` | Node 20 |
| actions/setup-dotnet | v5 | `26b0ec14cb23fa6904739307f278c14f94c95bf1` | Node 24 |
| actions/setup-node | v4 | `49933ea5288caeca8642d1e84afbd3f7d6820020` | Node 20 |
| actions/upload-artifact | v4 | `ea165f8d65b6e75b540449e92b4886f43607fa02` | Node 20 |
| actions/download-artifact | v4 | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | Node 20 |

Runtime declarations were checked in each action's `action.yml` at its pinned
commit. They are separate from the Node 22 selected for our test scripts.
Updating `node-version` alone does not update an action's implementation or
embedded dependencies. Review Dependabot Action-update PRs and upstream action
advisories, and update the runner as needed.

GitHub currently documents that **SHA-pinned actions do not generate Dependabot
alerts in the same way as semantic-version references**. Keep the SHA pins,
but do not rely solely on the alerts screen for Action vulnerabilities.
See the [documented limitations](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts#limitations).

## Browser libraries, application plugins and external services

The UI is first-party Razor markup, CSS, JavaScript and SVG under `wwwroot`.
There are no npm production dependencies, JavaScript CDN imports, React,
Bootstrap or jQuery packages, external web fonts, or application plugin loader.
Charts, filters, dialogs and timelines are implemented in this repository.
No Graph or Google API SDK package is installed; those services use HTTP/JSON.
Codex skills and development tools used to write the application are not shipped
as Bifrost runtime components.

| External dependency | Purpose | What to monitor |
| --- | --- | --- |
| Adlumin REST API | Primary investigation telemetry | API changes, availability, tenant/key access and ingestion quality |
| iboss cloud/reporting APIs | Optional direct User and URL Investigation web logs and explicit legacy recategorization requests | API contract, token expiry, reporter permissions, legacy categorization access and subscription key, discovered account/node scope; [setup](iboss.md). C# HTTP/JSON; no installed iboss SDK or new runtime package. |
| Entra / Microsoft identity platform | Investigator sign-in and Graph tokens | App permissions, consent, credentials, tenant policies, provider advisories |
| Microsoft Graph v1.0 and Defender hunting | Sign-ins, email/Safe Links context and file metadata/permissions | API/schema changes, licensing and least-privilege access |
| Google OpenID Connect and OAuth | Optional investigator sign-in and delegated API tokens | OAuth configuration, service-account credentials and delegation |
| Google Drive API v3 | Optional file metadata/access investigation | API changes, scopes and delegated account permissions |
| IPinfo Lite | Public-IP enrichment | Token, service changes and quotas |
| AbuseIPDB API v2 | User-requested reputation details | Token, service changes and quotas |
| Apple Private Relay egress CSV | Relay address classification | Feed availability, format and freshness |
| Spamhaus DROP IPv4/IPv6 | Two downloaded reputation feeds | Publisher advisories, format, trust and freshness |
| blocklist.de | Downloaded IP reputation feed | Publisher changes and feed integrity |
| IPsum level 3 | Downloaded aggregated reputation feed | Upstream repository changes and thresholds |
| FireHOL Level 1 | Downloaded aggregated reputation feed | Upstream repository changes and range interpretation |
| X4B VPN and datacenter IPv4/IPv6 | Four infrastructure classification feeds | Upstream repository changes and classifications |
| TweetFeed | Downloaded IP indicators | Feed changes and availability |
| Bifrost managed IP blocklist | Local investigator-maintained list and public EDL | Investigator access, notes privacy and firewall fetch/enforcement |

Provider and feed URLs are defined in `Program.cs`,
`Services/IpReputationService.cs`, `Services/ApplePrivateRelayService.cs` and
the relevant Graph/file services. Feed contents are parsed as data, not executed
as downloaded plugins. Feed/provider monitoring is separate from package CVEs.

SentinelOne, iboss, Silverfort, Google Workspace and Microsoft 365 records in
Adlumin do not imply those vendors' agents or SDKs are installed in Bifrost.
Patch their collectors/endpoints within their own product inventories. GreyNoise,
CrowdSec and abuse.ch are not current Bifrost integrations.

## Repeatable checks

From a development/CI checkout with the SDK in `global.json` installed:

```powershell
dotnet restore Bifrost.slnx -p:NuGetAudit=true -p:NuGetAuditMode=all -p:NuGetAuditLevel=low
dotnet list Bifrost.slnx package --include-transitive --no-restore
dotnet list Bifrost.slnx package --vulnerable --include-transitive --no-restore
dotnet list Bifrost.slnx package --outdated --include-transitive --no-restore
dotnet nuget why src/Bifrost/Bifrost.csproj SQLitePCLRaw.lib.e_sqlite3
```

For machine-readable reports, add `--format json` to the `dotnet list ... package`
commands and retain them with the release. Compare with the deployed package's
`Bifrost.deps.json`; do not assume a different workstation's restore is identical.
The existing package manifest records the source commit and ZIP checksum but
does not contain a full dependency inventory.

NuGet's vulnerability query does not necessarily fail the process when it lists
vulnerabilities. Review the report, or configure an explicit CI audit gate.
A proposed gate can treat high/critical warnings `NU1903`/`NU1904` and audit
retrieval failures `NU1900`/`NU1905` as errors; track lower-severity findings too.
This inventory did not change CI policy.
See [NuGet Audit configuration](https://learn.microsoft.com/en-us/nuget/concepts/auditing-packages).

On the IIS server, collect these read-only version details separately:

```powershell
dotnet --list-runtimes
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
    Select-Object ProductName, DisplayVersion, CurrentBuild, UBR
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' |
    Select-Object VersionString, MajorVersion, MinorVersion
(Get-Item "$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll").VersionInfo |
    Select-Object FileVersion, ProductVersion
$PSVersionTable.PSVersion
```

Also record the deployed release path/commit, enabled IIS modules, patch-management
status and any installed self-hosted runner version. A runtime configuration
baseline of `10.0.0` does not identify the actual patched runtime loaded by IIS.
Microsoft documents [ANCM version inspection](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/hosting-bundle?view=aspnetcore-10.0#module-version-and-hosting-bundle-installer-logs).

## Maintenance workflow

1. **Assign ownership:** application maintainer for NuGet/Actions/SDK; server
   administrator for Windows/IIS/Hosting Bundle/runner; security owner for alert
   triage, exceptions and confirmation that fixes reached production.
2. **Monitor:** review Dependabot PRs and advisories weekly; review Windows/.NET
   updates each patch cycle and respond promptly to relevant out-of-band fixes.
   Use the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide),
   [identity-library advisories](https://github.com/AzureAD/microsoft-identity-web/security/advisories),
   NuGet Audit, SQLite advisories and the action vendors' security notices.
3. **Triage:** record CVE/GHSA, affected component and version, app/test/host scope,
   exposure/prerequisites, fixed version, owner and due date. Absence of a
   Dependabot alert does not establish that a component is unaffected.
4. **Fix:** prefer updating the direct parent for transitive NuGet issues. If a
   parent fix is unavailable, evaluate a compatible explicit dependency override;
   document it and remove it when the parent catches up. Do not silently suppress
   an advisory or replace individual native DLLs without testing.
5. **Validate:** run Release build and backend, browser and deployment checks.
   Test sign-in, a real investigation, the evidence locker and IP enrichment.
   Recheck vulnerable packages and verify native SQLite when it changes.
6. **Deploy and close:** back up persistent data, deploy the verified artifact,
   verify its commit via `/healthz`, apply required host patches/restarts, and
   record deployed versions. Merge alone does not remediate an IIS installation.
7. **Refresh this inventory:** update both this guide and the CSV, retaining the
   new commit, release artifact, dependency reports, native version and host
   baseline. Dependencies can change during restore because lock files are not
   currently committed.

Useful next improvements are a vulnerability-failing CI gate, an audit schedule
that runs even without code changes, committed NuGet lock files with locked CI
restore, and a formal per-release SPDX/CycloneDX SBOM. They are not implemented
by this documentation change. Locking requires intentional updates and monitoring;
it is not a substitute for patching. See [NuGet lock files](https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files#locking-dependencies).

Administrator Settings uses the existing Microsoft.Data.Sqlite dependency and ASP.NET Core Data Protection with Windows DPAPI. No new package was added. The settings database and its separately protected key ring are described in [Settings security and recovery](settings.md).
