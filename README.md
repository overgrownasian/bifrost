# BIFROST

**Bridged Identity Framework for Rapid Operational Security**

A security investigation workbench with read-only evidence connections and optional, role-restricted user remediation, built with ASP.NET Core Razor Pages,
C#, CSS and plain JavaScript. The sidebar provides Phishing, User, Device, IP, URL, Email and
File Investigation, plus Evidence locker and administrator Settings. Entity investigations use the shared
timeline, raw evidence inspector, local times and network filters.

Double-click a timeline event to open its inspector in a large modal, or choose
**Large view** in the inspector header. Single-click still selects an event in the
dashboard. **Close** or Escape returns to the investigation; evidence tabs and
actions remain available in the modal.

Displayed email addresses open a confirmation to start an **Email Investigation**
using **Sender or recipient** in Adlumin and the loaded investigation's time window.
Pages without an investigation window use the last 24 hours. This includes dynamically
loaded summaries and permissions. Original JSON, URLs and editable inputs stay intact.

**Phishing Investigation** replaces the shared-document guide in the sidebar. Search a time
window for Microsoft and Google user reports, provider detections, and related submission
reviews. Filter by provider and record type, expand original evidence, and investigate
an email with the same time window. Microsoft reports and Google evidence come from
Adlumin; Defender phishing verdicts also use Microsoft Graph. See the
[phishing sources and limits](docs/phishing-investigation.md). The former
[shared-document guide](docs/shared-document-phishing.md) remains available at its existing URL.

Panels and titled subsections have independent **Collapse / Expand** controls,
including dynamically loaded evidence and dialog results. Most start expanded;
native disclosures such as Sign-in logs keep their initial defaults. Collapsing preserves inputs and loaded records. Invalid fields and evidence links
reveal their section, and printing includes collapsed content. See the
[collapse behavior and coverage](docs/collapsible-sections.md).

Choose **Customize view** to rearrange investigation panels with their drag handles,
resize them from the lower-right corner, and set collapsed or expanded defaults for
panels and nested disclosures. **Done** returns to investigation controls; ordinary
collapse clicks do not overwrite your defaults. **Reset to default** resets the current
view. Preferences are private to the signed-in investigator, saved on the server,
and restored across browsers and restarts. See [customizing views](docs/customizing-views.md).

For component versions, transitive packages, server requirements and CVE maintenance,
see the [dependency inventory](docs/dependency-inventory.md) and its
[complete NuGet package list](docs/dependency-inventory.csv).

| Investigation | Search |
| --- | --- |
| User | Username or email text in ingested records, with user behavior filters and a connected evidence timeline. |
| Device | Reported hostname, including a short name matching a fully qualified hostname. |
| IP | One IPv4 or IPv6 address, matched exactly across source, destination and endpoint evidence. |
| URL | Case-insensitive text contained in a web request or clicked URL, with associated users and recorded outcomes. |
| Email | Find messages by sender address, complete sender display name, recipient address or complete subject, then select a message to investigate. |
| File | Exact filename, full path, file ID, or reported MD5/SHA-1/SHA-256 hash. |

Routes are `/investigate/user`, `/investigate/device`, `/investigate/ip`,
`/investigate/url`, `/investigate/email` and `/investigate/file`; `/` remains the user view. All require
the existing investigator role and antiforgery protection. Mobile navigation
expands under **Investigations and connections**.

Email Investigation starts with a message list: choose **Sender email address**,
**Sender display name (exact)**, **Recipient** or **Subject (exact)**, enter the
known value and choose **Find emails**. Addresses, subjects and reported sender
names match the complete value, ignoring capitalization. Include punctuation and
subject prefixes such as `Re:`; partial words or phrases do not match.
Names come from explicit sender-name fields or structured/parsed From headers,
never from an actor or recipient name. Missing names cannot match; sender-address,
recipient or subject searches can find records that omit display names. A single
email nested in an Adlumin-ingested Defender alert or incident retains its reported
sender display names and message URLs. Multiple nested messages remain separate from
single-message matching to avoid mixing identities. Email searches combine direct
Microsoft Defender `EmailEvents` through Graph with the Microsoft 365 and Google
Workspace integrations ingested into Adlumin. Both lookups use the same search value
and time window, run independently, and retain the other provider's evidence on failure.
Graph uses literal field filters, verifies returned rows locally, and caps results at
2,000 records within the last 30 days; coverage limits remain explicit.
Adlumin requests first search a safe token from the reported email value on configured
`endpoint_data`/`complete_endpoint_data` feeds. Integration identity and the full
search value are verified locally; unrelated providers are excluded even when the
shared endpoint returns them. Exact name/subject searches use this targeted pass
without scanning all integration activity for partial-word coverage. Only a value
with no safe search token (such as `AND OR NOT`) falls back to bounded
`office365_events` and `google_workspace` scans, still verifying the full value.
The Adlumin portion excludes firewall, detections and other endpoint feeds.
There is no unfiltered fallback. Coverage warnings remain explicit. Records for the
same message are grouped across Graph and Adlumin without dropping source evidence;
selected Microsoft messages can then retrieve link evidence through Graph.
Each row shows the subject, sender address, reported display names, observed recipients, latest evidence time and
record count. Lists show 50 emails per page, with page controls and the full count
above and below the results. Select a subject to open its timeline and inspector; **Back to emails**
restores the cached list and page. Network message IDs group records; an internet
message ID joins that group only when its association is unambiguous. Matching
subjects alone never merge messages, and records without IDs stay separate.
The selected message opens **Connected evidence** with **Reported Senders**, **Recipients**
and **Links** in separate collapsible columns. Links contains **Reported Links** and
**Clicked Links** subsections. Expand a clicked URL to inspect accounts, actions and
local times. Repeated addresses merge within each
role; sender headers and envelope addresses do not verify who authored a message.
This view replaces the email's device/IP diagram, updates with the summary,
and stays independent of the timeline filters below it. The summary also shows
**SPF, DKIM and DMARC**. Loaded audit
`AuthDetails` and Defender `AuthenticationDetails` are supported; missing checks
stay unknown and conflicting results are shown together. Recipient addresses and
successful sends alone do not establish delivery. Click attempts include blocks
and overrides; a blocked attempt does not establish that the destination opened.

The summary automatically looks up the selected message ID in the same Adlumin
integrations and exact investigation time window, across recipients. An ambiguous
or incomplete internet-ID lookup does not combine additional message groups.
Adlumin's existing time, pagination and record limits apply. The summary is cached
privately until its parent investigation expires; **Refresh summary** repeats the
message lookups. Without a supported message ID, only loaded evidence is summarized.
Missing clicks mean none were observed, not that nobody clicked. The timeline
contains the original search records; the summary can include additional ingested
recipients and click records for the message ID.

For selected Microsoft emails, the summary also uses the configured Microsoft Graph
connection and `POST /v1.0/security/runHuntingQuery` to retrieve `EmailUrlInfo` reported
URLs and `UrlClickEvents` with `Workload = Email`. Both use the exact network message ID
and investigation window. Internet-only IDs first resolve through `EmailEvents`;
ambiguous or incomplete mappings do not retrieve or combine links. Google-only
messages do not initiate Graph link lookups. Link enrichment preserves the sender and
recipient evidence loaded by the combined search and Adlumin summary. This uses the existing
`ThreatHunting.Read.All` permission and Defender for Office 365 hunting availability.
Each table is capped at 2,000 records within the shared 120-second deadline; missing
permissions, partial coverage and unavailable data remain explicit.

**Reported Links** lists explicit message URL fields from the loaded/related Adlumin
email metadata and Graph `EmailUrlInfo` with source and
reported location, deduplicating identical URLs while preserving case-sensitive
paths. URLs are encoded plain text, never opened or fetched. Click-only URLs stay
in **Clicked Links**; narrative text and alert-console links are not
treated as message links. Missing URL metadata is an evidence gap, not proof of a
link-free email. This feature does not download mailbox bodies or Google documents.
Each reported or clicked URL has an **Investigate** button that searches the exact
URL in Bifrost's URL Investigation using the email's original time window. It does
not open the destination. Unsupported or oversized URLs show a disabled action
with an explanation; the reported value remains intact.
`MailItemsAccessed` remains excluded from Email Investigation.

Sender display names appear as clickable boxes beneath **Reported Senders** in the
selected email's connected evidence. Clicking a name asks for confirmation, then
starts a **Sender display name (exact)** email investigation with that literal
name and the original time range. Cancel keeps the current evidence open. The cards
also work after a summary refresh; names remain reported evidence, not verified identities.

File Investigation accepts an exact **filename, document ID, full path or hash**.
Choose a document when multiple files match; identical names do not merge files.
In a user event inspector, **Investigate file** opens the reported document and
loads its Adlumin history across all users in the same time window. Native IDs
keep renamed files together. The file overview shows hosting/location, reported
owners and creation evidence, sharing changes, and observed access. Filters isolate
sharing, access, changes, creation and deletion; original logs remain inspectable.

**Check current access** separately reads present metadata and permissions from
Microsoft Graph or Google Drive. It does not download file contents or modify
sharing. Microsoft site resolution requires `Sites.Read.All` application permission
with admin consent (or appropriate selected-site grants). Google needs a Drive
service-account connection with `drive.metadata.readonly`; the configured account
must be able to access the file. Missing access stays unverified. Setup is on
Connections and in the [file investigation plan and documentation](docs/file-investigation.md).

Completed investigations are cached in server memory for 30 minutes per signed-in
investigator. Back, reload and the sidebar reopen saved evidence without querying
Adlumin or IPinfo again. Timeline filters, page, selected event, inspector tab and
scroll position return with it. **Refresh evidence** explicitly runs a fresh search;
relative windows advance, while custom bounds remain fixed. The slim saved-evidence
bar shows load and expiry times in local time. Local threat-list checks use the
latest downloaded copies even when evidence is restored.

Opaque result URLs require the same investigator, tenant and investigation type.
Network-range changes require a new search. Evidence remains server-side; browser
session storage holds only view preferences and opaque IDs. Responses still use
`no-store`. The cache is bounded to 128 MiB total / 64 MiB per result and may evict
earlier under pressure. Expiration or a server restart removes saved results;
unavailable entries show a new-search prompt. Graph sign-in and Safe Links dialogs
remain independent on-demand queries. This cache is for navigation, not archival storage.

The **Evidence locker** preserves selected records in durable, private-by-default
cases. Check multiple events in an investigation timeline and choose **Add to case**,
or choose **Save to case** in an event inspector or Graph evidence view, then
add annotations and ordered story sections linked to the chronological timeline.
Cases can be shared with the deployment's investigators, closed/reopened, printed
or exported as a ZIP with originals, capture context, CSV, history and SHA-256
hashes. [Evidence locker documentation](docs/evidence-locker.md) covers access,
storage paths, limits and backups. The SQLite database stays outside the checkout
and deployment releases; backups must be configured separately.

These searches use the configured Adlumin feeds, including normalized and embedded
provider records. Email searches use ingested mail metadata; file searches use
reported file fields. Results depend on provider coverage and existing query limits.
New investigations do not add mailbox, file-storage or endpoint-console permissions.
Unknown or unsupported fields may remain only in raw evidence.

**URL Investigation** searches iboss web requests, Microsoft Safe Links clicks and
recognized HTTP request fields in the configured Adlumin feeds. Enter a domain,
path, query fragment or any literal URL substring. Matching ignores case; `*` and
other query punctuation are literal characters, not operators. Descriptions,
filenames, mail recipients and document URLs alone do not count as browsing.
Connected evidence shows reported users and IPs. Web activity groups records by
user, exposes matching URLs/hosts and filters requests, clicks, allowed, blocked,
overridden, pending and unknown outcomes. Counts are evidence records, not unique
human visits; missing actors remain unattributed. URLs are inert text and Bifrost
does not visit them. The inspector retains each original log, and navigation uses
the existing investigator-scoped cache.
In User Investigation, an iboss web event with a destination exposes **Investigate
URL** beside **Save to case**. This opens a URL contains search across users using
that request's URL (or reported host) and the exact original time window.

Adlumin's text API does not reliably return mid-word substrings. URL investigations
first retrieve a candidate page for iboss, Safe Links and a safe search token from
each activity feed, then scan every configured feed's time window without a text
prefilter and verify URL fields locally. Detection feeds use only the broader scan.
Duplicate candidate/scan records count once. The existing 90-second, page, 5,000
retained-record and 32 MiB limits still apply. An interrupted scan is explicitly
partial, even when the candidate pass found matches. On busy tenants, use a short
custom window for more complete coverage. No additional Graph permission is needed.

iboss web-filter CEF records are recognized on Adlumin's general feeds as well as
the firewall feed. `suser` supplies the reported account; an explicit `subjectId`
also supports user matching. URL/device-name mentions do not associate a record
with a user. Timeline entries show the action, destination, request method,
categories and policy group. The inspector adds the full request, client/public/
private IPs, device, byte counts, duration, threat/DLP flags and provider metadata.
The outside-network filter uses client IPs, not the destination website. Native
iboss request time is interpreted as UTC and shown separately from Adlumin's event
time, in the viewer's local timezone. Routine blocks are activity; explicit malware,
command-and-control and DLP events are detections. Original records are unchanged.
Select **Web Browsing** in User Behavior to filter the timeline to that user's
iboss web requests, with allowed/blocked outcomes and destination sites in the
titles. Counts are request records, not unique sites or confirmed page visits;
iboss administrative audit records are excluded. The filter combines with the
existing network, source and record-type filters.

Optional **direct iboss API logs** join User and URL Investigations alongside
Adlumin. Configure the encrypted API token under **Settings → Data connections →
iboss**, restart and test the connection. See [iboss setup and lookup limits](docs/iboss.md).
Direct records retain iboss API provenance and original JSON; complete native
request identities merge duplicate Adlumin/API records while preserving both originals.

Choose **Custom range…** under **Time range** to use calendar/date-time pickers
for an exact start and end. This works across all five investigation types,
Recent sign-ins and All Safe Links clicks. Pickers use the browser's local time
zone, shown below the fields, and submit explicit UTC instants. Invalid local
times during a daylight-saving gap are rejected; a repeated local hour exposes
first/second occurrence choices with UTC offsets. Custom windows are limited to
seven elapsed days (168 hours), cannot end in the future, and do not silently
move forward on refresh. Main investigations can search older retained Adlumin
data; Microsoft views retain their existing last-31-days validation.

An explicit investigation window is inherited by both Microsoft dialogs and can
be changed independently there. Presets still query a rolling window ending now.
Custom fields stay collapsed for presets. Preset searches work without JavaScript;
local custom time conversion requires JavaScript. Provider retention, pagination,
record and response-size limits still apply to custom windows.

## One organization per deployment

Each deployment has its own sign-in configuration, Adlumin tenant, optional data
connections, secrets and saved network ranges. It does not host multiple customers.
Set `Organization:Name` (development `.env`: `BIFROST_ORGANIZATION`) to label the
workspace. No organization-specific public IP ranges ship in the defaults.

Investigator access and the accounts being investigated are separate:

| Setting | Purpose |
| --- | --- |
| `Authentication:Provider=Entra` or `Google` | Choose one provider for investigator login. |
| `Adlumin` | Investigate the Microsoft, Google and other evidence ingested by this organization. |
| `MicrosoftGraph` | Optional direct Microsoft sign-in and Defender click queries, with either login provider. |
| `AuthenticationNetworks:ExpectedCidrs` or Connections | This organization's expected networks. |

An investigated person can have Microsoft accounts, Google accounts, or both;
they do not need a Bifrost account. Exact full email addresses scope behavior
counts. A bare username matching different actor addresses requires a full email
before counts are shown; the timeline still retains the matching evidence.
Microsoft sign-in account suggestions use Microsoft evidence only. Bifrost does
not assume matching names identify the same person, resolve cross-provider aliases,
or provide a persistent identity directory.

The behavior summary currently uses Adlumin evidence. Direct Microsoft Purview
audit queries and Google Reports behavior connectors are not implemented yet.
Google investigator login does not grant Google Reports access. Future direct
connectors must retain provider-specific identities, source coverage and native
event IDs so unavailable data does not appear as a confirmed zero or count twice.

Device and file queries send a plain alphanumeric prefilter token, then verify
the complete value locally. Email searches retrieve the reported value first, then
enforce the Microsoft/Google integration restriction and compare email fields locally.
Email integration scans are only needed when the value has no safe token. IPv6 searches scan the bounded time window
without a text prefilter so equivalent address spellings can match; busy tenants
may need a shorter lookback. Query operators are not sent from those search inputs.

## Run locally

For the private GitHub CI package and later Windows/IIS deployment, see
[IIS deployment](docs/iis-deployment.md). CI runs without live API credentials;
production deployment remains disabled until its IIS runner and configuration
are provisioned. Saved server data and production credentials stay outside
application release folders.

This workstation was checked: SDK **10.0.404**, ASP.NET Core runtime **10.0.15**.
The app targets **net10.0**; global.json pins the SDK feature band. No Node build,
database or external frontend assets are required.

From the repository root:

~~~powershell
dotnet restore Bifrost.slnx
dotnet run --project src/Bifrost --launch-profile demo
~~~

Open [http://localhost:5187](http://localhost:5187). The sample account is
**alex.morgan@example.com**; searching another account genuinely filters those
sample records. Display times use the browser's local timezone, including daylight
saving time; headings identify the zone and individual times show its abbreviation.
Timeline dates, chart labels, inspector/provider facts and IP lookup times use the
same zone. Raw JSON, API query windows and event ordering preserve their original
instants. Without JavaScript, the timeline is explicitly labeled UTC.
Stop the process with Ctrl+C before
rebuilding on Windows.

Anonymous demo access requires **Development**, **AllowLocalDemo=true**, a
loopback request, and **no sign-in, Graph, Adlumin or IPinfo credentials**. Production
requires configured Entra or Google Workspace investigator authentication. Once
credentials are configured, use the HTTPS profile.

## Investigator sign-in: Microsoft Entra

For the first local startup, BIFROST reads **.env at the repository root** and imports its supported values into encrypted database storage. Later changes belong in **Settings**, restricted to **Bifrost.Admin**. See [administrator Settings, migration and recovery](docs/settings.md). Bootstrap with **.env.example** or your existing file:

~~~dotenv
ENTRA_APP_ID=<application-client-guid>
ENTRA_TENANT_ID=<directory-tenant-guid>
ENTRA_APP_SECRET=<client-secret-value>
ADLUMIN_API_KEY=<api-key>
ADLUMIN_TENANT_ID=<adlumin-tenant-id>
ADLUMIN_PAGINATION_MODE=Scroll
IPINFO_API_KEY=<optional-ipinfo-lite-key>
~~~

The Entra entries automatically enable Entra authentication unless
`BIFROST_AUTH_PROVIDER=Google` is explicitly selected. **ENTRA_APP_SECRETID is
ignored**: sign-in uses the secret value, not its ID. The two tenant IDs are
separate settings. Use plain NAME=value entries with optional matching quotes;
values are literal, with no variable expansion or shell execution. Full-line
comments begin with # or ;. Keep comments on their own lines.
The existing name `IPInfo_API` also maps to the IPinfo key; use one name. If both
names exist, `IPINFO_API_KEY` takes precedence.

Once imported, database Settings take precedence for managed fields. Use the Settings forms, then restart the HTTPS development server to apply connection changes. Named networks and feed switches apply immediately. The System category provides verified legacy-file cleanup; the database and protected keys live outside the checkout. See [Settings](docs/settings.md) for bootstrap-only controls and recovery.

Authentication is implemented, including authorization code + PKCE, issuer
validation through Microsoft.Identity.Web, secure HTTP-only session cookies,
antiforgery protection, and an investigator role enforced on all investigation
pages and handlers. A session lasts one hour without sliding renewal.

1. In Microsoft Entra, register **BIFROST** as a **single-tenant web application**.
2. Add Web redirect URIs:
   - `https://localhost:7187/signin-oidc`
   - `https://localhost:7187/signout-callback-oidc`
   - Add the equivalent URLs for the production HTTPS hostname.
3. Set the front-channel logout URL to `https://localhost:7187/signout-oidc`
   for local testing (use the production hostname when deployed).
4. Create an enabled app role with value **Bifrost.Investigator**, allowed member
   type **Users/Groups**. In **Enterprise applications → BIFROST → Users and groups**,
   assign the role to the intended investigators. Set **Assignment required** to Yes.
5. Create a client secret and configure it locally as shown below. Workspace sign-in
   itself needs no Graph API permissions; direct sign-in logs need the permission below. Apply organizational
   Conditional Access/MFA policy to the enterprise application.
6. Trust the development HTTPS certificate, then launch the HTTPS profile.

~~~powershell
dotnet dev-certs https --trust
dotnet user-secrets set "Authentication:EntraEnabled" "true" --project src/Bifrost
dotnet user-secrets set "AzureAd:TenantId" "<directory-tenant-guid>" --project src/Bifrost
dotnet user-secrets set "AzureAd:ClientId" "<application-client-guid>" --project src/Bifrost
dotnet user-secrets set "AzureAd:ClientSecret" "<secret-value>" --project src/Bifrost
dotnet run --project src/Bifrost --launch-profile https
~~~

Use your secret-management workflow for actual secret values; never commit them.
User Secrets are development-only storage outside the repository, not an encrypted
production vault. Keep the registered callback URLs exact. The tenant must be a
GUID; `common` and `organizations` are rejected.

With Entra enabled and no Adlumin credentials, investigators still see labeled
demo data. With Adlumin configured, live failures remain live failures and never
substitute sample events. Role changes require a new sign-in to update an existing
cookie; this prototype does not implement immediate session revocation.

## Investigator sign-in: Google Workspace

Use this alternative for a deployment whose investigators sign in with Workspace.
An Entra tenant is not required. Create a Google OAuth **Web application** client
in the organization's Google Cloud project and configure its consent audience.
Register `https://localhost:7187/signin-google` and the equivalent callback for
the deployment's production HTTPS hostname. Configure:

~~~dotenv
BIFROST_AUTH_PROVIDER=Google
GOOGLE_AUTH_CLIENT_ID=<oauth-web-client-id>
GOOGLE_AUTH_CLIENT_SECRET=<oauth-web-client-secret>
GOOGLE_AUTH_DOMAINS=example.org
GOOGLE_INVESTIGATORS=analyst@example.org,lead@example.org
~~~

Domains and investigator emails are comma-separated in `.env`. For production,
use `Authentication__Provider=Google`, `GoogleAuthentication__ClientId`,
`GoogleAuthentication__ClientSecret`, and indexed array environment variables
such as `GoogleAuthentication__AllowedDomains__0=example.org` and
`GoogleAuthentication__Investigators__0=analyst@example.org`.

The standard OIDC middleware validates Google's signed ID token, issuer,
audience, expiry and nonce; sign-in uses authorization code + PKCE. Bifrost also
requires a verified email, an allowed `hd` hosted-domain claim and an explicitly
listed investigator email before granting its investigator role. An email suffix
alone does not authorize access. Only `openid`, `email` and `profile` are requested.
See [Google's OIDC setup and claim reference](https://developers.google.com/identity/openid-connect/openid-connect).

The Google allowlist is checked against the configured policy on each cookie
request; restart after editing server settings. Sign-out ends the Bifrost session,
not the browser's Google session. Google service-account/domain-wide-delegation
settings for reporting are separate and do not belong in these OAuth client fields.
Google authentication has offline middleware coverage; live Google consent and
sign-in still need testing with an organization's OAuth client.

## Connect Adlumin

~~~powershell
dotnet user-secrets set "Adlumin:ApiKey" "<api-key>" --project src/Bifrost
dotnet user-secrets set "Adlumin:TenantId" "<adlumin-tenant-id>" --project src/Bifrost
~~~

The server uses `https://api.adlumin.com/v1/`, sends `x-api-key` and scopes
requests with `tenant_id`. Credentials never enter browser JavaScript.
Requests use IHttpClientFactory, cancellation, a 25-second per-request timeout,
a 90-second overall budget, up to three retries with increasing backoff for HTTP
429, and one retry for transient server failures. Retry-After is honored up to
five seconds; longer waits are reported to the investigator instead.
Redirects are disabled to keep the API key on its intended host.

### API contract discrepancy

The supplied brief describes **start/end/query**, 500 records and **scroll_id**.
The public N-able reference checked during implementation instead describes
**since/until/search**, **page/per_page** (maximum 100) and **total_count**.
Both request modes are implemented; there is no automatic switch or invented
query grammar.

| Configuration | Behavior |
| --- | --- |
| `Adlumin:PaginationMode=Scroll` (default, verified against this tenant) | Sends ISO 8601 start/end and a type-specific plain-text prefilter (the username portion for user searches). Verifies the full typed subject locally. Splits ranges into windows of at most 24 hours, newest first, and follows scroll_id within each window. Stops when the reported total is reached, the page is empty, or the cursor is absent. |
| `Adlumin:PaginationMode=Page` | Sends since/until, a free-text search, page and per_page=100. Follows total_count; otherwise continues full pages until a short/empty page. Also checks matches locally. |

For the currently documented numbered-page contract:

~~~powershell
dotnet user-secrets set "Adlumin:PaginationMode" "Page" --project src/Bifrost
~~~

**Verify the contract against your tenant before relying on live results.**
The configured tenant has been checked with the Scroll start/end format: a
24-hour detections request returned real records in a records array with
records_returned/total_records metadata. An empty result uses a failed field
with value "No records found". Both shapes are supported; other failed responses
remain errors. Firewall and endpoint_data return 500-record pages with scroll_id.
The tenant's plain-text query parameter has been verified with matching account
activity and a nonexistent-account control. Full email queries broaden the
provider's search, so the prefilter uses the username portion and local matching
still requires the complete user input.
Seven-day queries succeeded initially but their continuation requests returned
HTTP 403. Daily query windows avoid those large multi-day cursors. An initial
authentication denial and a rejected continuation now produce different messages.
Scroll tokens are consumed in the same request, never stored across investigations.
Expired/rejected tokens are shown as incomplete evidence rather than restarting
silently. URLs are rejected before reaching 8 KB.

Defaults query **detections**, **endpoint_data**, and **firewall**. Live
endpoint_data responses in this tenant contain historical account and Microsoft
365 audit activity, despite the newer public reference describing a different
contract. The allowlist also supports device_data, network_data and
complete_endpoint_data. These remain disabled pending verification of their
actual response and field maps. Aggregate objects are rejected as timeline records.

### Mapping and completeness

The UI consumes a provider-independent SecurityEvent. Normalization uses documented
detection/firewall fields plus verified endpoint audit fields: event_time/timewritten,
detection_type/activity/event_type/action, information/summary/message_raw,
account_used/username_email/username, severity/severity_name, source/destination
host names and addresses. No numeric risk score is converted into a severity.

Add verified tenant fields under **Adlumin:Fields** using configuration arrays.
For example, `Adlumin:Fields:Account:0=identity.username` adds that path.
Literal dotted keys and nested dotted paths are supported. String timestamps must
parse as dates; unknown timestamps stay unknown and are excluded from the chart.
Other missing fields remain “Not mapped.” Original JSON is preserved.

User investigations accept matches in account/participant fields, including native
actors, affected accounts, mailbox owners, senders, recipients and sharing targets.
Outgoing **Send**, **SendAs** and **SendOnBehalf** audit logs only qualify when the
sending actor (`UserId`) or explicit send-as address (`SendAsUserSmtp`) matches.
Recipients, mailbox owners and on-behalf addresses alone cannot include these logs.
Bare usernames match complete account names in UPN or domain-qualified forms;
qualified searches retain their domain. Filenames, subjects, URLs and narrative
text alone do not qualify. Adlumin's text query only supplies candidates for this
local check. Narrative-only references without an identity field are excluded.
Keep raw telemetry diagnostics outside synced workspaces; this development
environment uses the user's .codex/scratch/bifrost-telemetry directory.

In User Investigation, select a mail-related event and choose **Investigate email**
beside **Save to case**. A usable network message ID (preferred) or internet message
ID opens the selected message immediately from loaded evidence, with the same time
window. The Adlumin summary lookup loads recipients and authentication by ID;
Microsoft link evidence is enriched through Graph. **Refresh evidence** searches for additional logs using that
exact ID. An internet ID associated with multiple message groups opens a chooser.
Without a usable ID, the action offers subject/sender/recipient search. Mail-access
records can offer their listed subjects, while MailItemsAccessed remains excluded
from email results. The direct action resolves the original event from the
investigator's private cache and requires antiforgery protection.

Common Adlumin records also receive these timeline and inspector details:

- **Adlumin detections:** detection ID, status, acknowledgement and reported
  narrative. Embedded Entra risk evidence adds affected user, client IP, risk
  type/state/level, location, user agent, techniques and separate activity/detection
  times. Risk assessments do not count as successful or failed authentication.
- **Defender alerts/incidents:** native title, status, severity, classification,
  determination, techniques and affected accounts/devices/IPs, with per-alert and
  per-evidence verdict/remediation details. Associated IPs are not automatically
  treated as sign-in sources. The inspector shows at most 20 alerts and 30 evidence
  entries, with a notice when the unchanged raw record contains more.
- **OneDrive/SharePoint:** application, platform, managed-device state, folder,
  item/site IDs, request method and client correlation. IP-shaped device labels
  remain reported labels, not physical device identities.
- **Inbox rules:** name, sender/subject conditions, forwarding/redirect targets,
  move/copy folder, delete/mark-read/stop-processing flags. These describe rule
  configuration, not proof that the rule processed any messages.
- **Microsoft 365 alerts:** alert/policy metadata, affected account and reported
  time window. Email-send-limit alerts show internal/external recipient totals
  separately from the service actor and individual sent-message counts.
- **Windows DNS debug records:** decoded query, record type, received/sent
  direction, peer, server, transaction and response code when the packet is a
  response. Query flags are not proof of a returned answer. Original DNS debug-log
  timestamps without a zone are labeled as such; the collector timestamp remains
  the timeline time. The queried domain does not become a device node.

The same Defender mapping applies to endpoint records from azure_windef_alerts
and azure_windef_incidents. Message evidence includes subject, sender, recipient,
delivery, message IDs and URLs; each entity retains its own verdict/remediation
state. A single related message enables **Investigate email** without guessing
which message to use when an alert contains several.

Microsoft 365 AlertEntityGenerated records explain the reported click outcome and
later verdict changes. AirInvestigationData records show the investigation state,
related alert/entities and supplied action states. These appear as detections and
do not add sign-in, email-send or click counts. Security records sampled for vcolson
included two AIR payloads truncated by Adlumin at 10,000 characters. Only complete
top-level fields are recovered; partial action arrays are omitted, a completeness
notice is displayed, and the original truncated JSON is preserved. Mail relay and
otherwise untyped evidence IPs are not assumed to be authentication sources.

Detection payloads can be JSON or Python-style literal data. Bifrost uses a bounded,
non-evaluating parser and rejects malformed, duplicate-key, executable or oversized
payloads. Parse failures retain the readable wrapper and original JSON. No actions
described in a detection are executed. AudioCodes SIP logs are intentionally unchanged.

This coverage was checked against a 1,873-record live Adlumin sample on November 13,
2026 (recent endpoint/firewall/detection pages and two user-focused endpoint queries),
plus synthetic edge cases. It is not a complete tenant inventory. Field semantics
follow Microsoft's [audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema),
[riskDetection](https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0),
[Defender alerts](https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0)
and [DNS logging](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics).

Silverfort Admin Console CEF records receive provider-specific enrichment:

- `NewIncident`: affected accounts, resource, status, incident window, reported
  authentication count, narrative and IDs. Impossible-travel narrative IPs join IP
  enrichment and pivots with explicit provenance; they are not treated as structured
  login sources. Other incident kinds use the same envelope, including brute force,
  denied MFA, repeated MFA prompts, flagged IPs, Kerberoasting and lateral movement.
- `Authentication` / `ServiceAccount`: account, source and destination, protocol,
  service, request result, risk, policy, mode and MFA details when supplied.
  A deny policy alone does not imply a denied request.
- `MFA`: response and request result shown separately; this step does not add another
  authentication attempt to the behavior count.
- `EntityRiskLevel`: previous/new risk and entity name without guessing its type.
- `Audit`: readable system audit message and actor when present.
- `DailyInsights`: aggregate snapshot, excluded from individual activity counts.

Incident records are detections; risk changes and system audits remain activity.
Collector addresses never become client devices or authentication sources. Native
event times and incident windows use the existing local-time display; the raw record
is unchanged. Numeric severity values are retained without guessing their scale.
Mappings were verified against supplied/live Adlumin records and Microsoft's
[Silverfort incident rules](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/Silverfort/Analytic%20Rules)
and [Silverfort workbook](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Silverfort/Workbooks/SilverfortWorkbook.json).
Authentication, MFA and daily-insight variants have synthetic coverage; the live
sample contained incidents, risk changes, service-account requests and audits.

Supported list envelopes are a root array, data/results/records arrays, or
hits.hits. Elasticsearch _source is used for mapping while the complete hit is
preserved. Both total_count and total_records metadata are honored. Unknown
envelopes raise an explicit error, not an empty “success.”

Search is a case-insensitive **substring match across string values**, including
nested records. It is an investigation lead, not proof of account ownership.
Charts, counts and connections describe returned matches, not all tenant activity.
Connections mean co-occurrence in matching records, not inferred causation.

### Firewall evidence

Firewall records receive readable action/application titles, source and destination
IP/port routes, policy rules, zones, interfaces, NAT translations and session details.
The tenant's original Palo Alto PAN-OS CEF messages supply fields that Adlumin leaves
empty or relabels. Original CEF action/protocol values take precedence; conflicting
Adlumin labels remain separate inspector facts. Source users, destination users and
the reporting firewall are kept distinct. Parsed client hosts and connection/NAT
IPs participate in device/IP searches and existing IPinfo enrichment.

Threat logs show the reported signature and category. An alert is not described as
a block or proof of compromise. Traffic records remain activity unless Adlumin
delivers them as explicit detections; they are not authentication events. Numeric
CEF severity and UBA scores are displayed as reported, without inferred risk levels.
Occurrence times and original JSON are preserved. Processing times use local display.

CEF parsing handles escaped separators and spaced values, with a 1 MiB/512-field
limit. Malformed or duplicate-key CEF falls back to structured fields with a visible
note. Vendor-specific custom slots are mapped only when their labels match. Other
firewall formats receive available structured fields; arbitrary vendor text is not
guessed. Provider facts precede external IP context in the inspector.

References: [Palo Alto traffic CEF fields](https://docs.paloaltonetworks.com/strata-logging-service/log-reference/network-logs/network-traffic-log/network-traffic-cef-fields),
[Palo Alto threat actions](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/threat-log-fields),
and the [CEF escaping standard](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm).

### SentinelOne evidence

SentinelOne records forwarded through Adlumin receive provider-specific titles
and device/IP mapping. Agent inventory records are labeled **Device status**,
with the reported connection state and active-threat count. The inspector shows
last logged-in user, agent version and last-seen time, protection modes, and
separate remote-shell permission/session flags when those fields exist.
Missing fields stay unknown; numeric UBA scores are not converted into severity.

Use **Activity** to exclude status snapshots, **Device status** to inspect them,
or choose **SentinelOne** in the product/feed filter. Activity charts exclude
snapshots; relationship graphs still include their device/account associations.
The total is labeled Records because status observations are not necessarily
actions. Snapshot records remain individually selectable with their original JSON.

Threat records expose supplied classification, analyst verdict, incident and
mitigation status, file/hash and storyline details. Activity records use the
provider's description and reported actor. These mappings follow the
[documented SentinelOne field structures](https://github.com/elastic/integrations/blob/main/packages/sentinel_one/docs/README.md)
and the tenant's observed agent record; threat/activity shapes also have synthetic
regression fixtures. No successful remediation or new sign-in is inferred.
Explicit Adlumin detections retain their detection classification.

Flattened Adlumin fields take precedence over embedded message_raw/content JSON;
embedded parsing is capped at 1 MiB. Malformed or larger embedded payloads remain
available as raw evidence. No live SentinelOne console query or cross-snapshot
state-change inference is performed.

Browser verification used a live six-hour investigation with 407 records,
including five SentinelOne agent snapshots. Product/type filtering, mapped
device/IP details, original JSON and snapshot exclusion from the 402-record
activity chart were verified. The updated controls also fit a 375-pixel viewport.

### Microsoft 365 evidence

Exchange **MailItemsAccessed** rows distinguish **Bind** message access from
folder **Sync** using the reported `MailAccessType`. Email Investigation excludes
these events; they remain available in User Investigation and other matching
investigations. The title previews a subject
or sync folder; the summary shows the reported client, folder, listed message
entries and result. The inspector keeps folder/message associations with numbered
subjects, message/item IDs, sizes, reported item times and client request IDs,
plus mailbox owner, access role, client/application/session context and the
original operation count. It shows up to 12 folders and 12 message entries, with
explicit overflow notes and every original entry preserved in raw JSON.

Operation counts and listed message entries are separate quantities; neither
is a count of unique messages read by a person. Sync can cover messages that are
not individually listed. Access does not establish a human read, and Exchange's
`ExternalAccess` flag is separate from the configurable network-range assessment.
No read count is added to User Behavior. See [Microsoft's MailItemsAccessed guidance](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts).

Exchange **Send**, **SendAs** and **SendOnBehalf** rows show the message subject
and a compact recipient preview. Open the evidence inspector for reported To,
CC, BCC, untyped recipients, recipient count, message size, internet/item IDs,
folder at the operation, requested Save to Sent Items flag, attachment text,
sensitivity, mailbox/delegation and client/application/session details.
The embedded `Item` object and flattened recipient fields are supported; Email
Investigation also searches explicit recipient categories and delegated mailbox
addresses. Long recipient lists show the first 12 with an overflow note; raw JSON
retains all entries. Full subjects remain available in the inspector.

An untyped `Item.Recipients` or `recipientList` cannot establish To versus CC/BCC.
Missing fields say **Not reported**, not **None**. The sending actor remains
separate from the mailbox owner. A successful send audit does not establish final
delivery or a read; failed or unknown results are labeled as attempts or recorded
operations. See Microsoft's [Exchange audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#exchangemailboxauditrecord-schema).

Choose **Microsoft 365** in the product/feed filter to inspect Entra sign-ins,
directory audits and Office 365 audit records forwarded by Adlumin. Embedded
message_raw/content JSON uses the same 1 MiB parsing bound as SentinelOne; the
original record remains intact. Native occurrence time takes precedence over the
forwarder's timestamp, with Adlumin processing time shown separately when present.

Sign-ins name the application and use the native error code for their outcome.
Code 70016 (AuthorizationPending) is labeled **Sign-in authorization pending**,
not an unsuccessful attempt or a completed sign-in. Its original status detail
remains visible. Missing application names are explicit, and application/resource
IDs are shown when supplied; nearby timestamps alone do not establish that two
records belong to the same authentication flow. This follows Microsoft's
[error-code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes).
The inspector separates browser/device details, reported management/compliance,
authentication requirement, MFA evidence, Conditional Access and risk fields.
An existing MFA claim does not establish a fresh prompt, and a policy that was
not applied does not become enforced because its authentication strength was
satisfied. Applied policies and report-only evaluations are shown separately;
inactive policy counts keep the inspector readable.

Adlumin can truncate embedded Entra sign-ins at 25,000 characters. For the
`azure_auditlogs_signins` feed, Bifrost recovers fully received top-level JSON
fields, flags the source as incomplete in the timeline and inspector, and leaves
partial objects and values unknown. Malformed JSON is not repaired; the original
record remains unchanged. The same 1 MiB bound applies to this recovery.
Code 70044 is labeled **Sign-in session expired**, with the reported failure
reason ahead of the MFA and Conditional Access context.

Directory audits distinguish the initiating user/application from affected
resources and list changed property names. File and mail audit records expose
the operation, actor, file/resource, mailbox owner and reported result when
available. Unified audit ResultStatus is not treated as authentication success.
Entra STS audit records (`UserLoggedIn`, `UserLoginFailed`, or record type 15)
show the sign-in outcome and `ErrorNumber`/`ErrorCode` ahead of the separate
audit/HTTP result. A 53003 / BlockedByConditionalAccess event is labeled **Sign-in
blocked by Conditional Access**, even when ResultStatus says Success. Code 70016
remains authorization pending. This follows Microsoft's [STS result semantics](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)
and [Conditional Access errors](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access).
Name/value arrays and flattened fields expose OS, browser, user agent, reported
compliance/management, device name/ID, session and inter-/intra-system IDs, request
type and the raw authentication-method code. A false `IsCompliantAndManaged`
does not establish that the device is unmanaged. Policy names and MFA results
are not inferred from these fields. The known Microsoft Graph resource ID is
labeled separately from the requesting application; unknown app IDs stay visible
without guessing their names or making additional API calls. Sign-in titles use
the reported application name, or **Bifrost** when its application ID matches this
deployment's `AzureAd:ClientId`. STS summaries identify the resource separately;
Microsoft Graph is never substituted for an unknown requesting application.
An unnamed application can inherit a reported name from another authentication
record with the exact same application ID in the current investigation. The
inspector identifies that source record; conflicting names remain unresolved.
This needs no extra API permissions and never copies sign-in outcomes between
records. Audit actor UPNs are used when `UserId` is absent and the actor is unique.
Native audit IDs remain separate from Graph sign-in IDs in stored evidence.
The timeline groups Entra sign-in and STS audit records only when their native
attempt ID and account match exactly, including Adlumin-only pairs. Correlation
IDs, session IDs and nearby timestamps are never used to join attempts. Each row
shows its original-log count; the inspector's **Original log** selector switches
between each source's details and untouched JSON. The detailed Entra sign-in is
preferred for the row, while detection severity and outside-network evidence
from either source remain visible. **Save to case** retains every original log.
Defender TIMailData records expose subject, senders, recipients, reported verdict,
delivery action/location and detection method. Explicit Phish/Malware verdicts
join detections without assigning a severity or inferring that mail was blocked.
Collector labels such as Office 365 General Events are not mapped as devices.

These mappings follow the supplied Entra sign-in sample and observed tenant
records, plus Microsoft's [sign-in status](https://learn.microsoft.com/en-us/graph/api/resources/signinstatus?view=graph-rest-1.0),
[directory audit](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0),
and [Office 365 audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema).
Unrecognized operations retain their original name; unmapped fields remain in
the raw record. This is normalization of retrieved evidence, not a direct Graph
or Defender query or a current security-state assessment.

In **IP Investigation**, Connected evidence places the investigated IP between
associated users/accounts and devices. Each node counts matching records and
filters the timeline when selected; selecting it again clears that filter.
Accounts come from the normalized account/actor field, excluding explicit
reporting-service identities. Arbitrary recipients or addresses inside raw JSON
are not treated as users. Matching ignores case and surrounding whitespace but
does not assume a username and an email alias represent the same account.
Microsoft records use an explicit `userPrincipalName` when supplied, so a risk
record's display label and that account's sign-ins group under the same UPN.
IP-valued host fields stay IP evidence; collector-generated browser/OS descriptions
are not device identities. Original labels and client details remain in the inspector.
The outside-network toggle limits users, devices and counts to outside-source
activity. **All related entities** includes the complete user, device and IP lists,
including entries beyond the four shown on each side. Associations describe
co-occurrence in evidence, not ownership of an IP or proof that a person used it.

Verification: 77 automated checks passed. Live browser searches returned 2,072
records for directory/file inspection and 165 records for sign-in/mail inspection,
without provider warnings. Verified native sign-in time and MFA claim details,
actor/target separation, file names, mail verdict versus delivery, raw evidence,
product filtering and a keyboard-scrollable desktop inspector. The 375-pixel
layout has no horizontal overflow and retains normal document scrolling.

### Direct Microsoft Graph sign-ins

The User Investigation timeline no longer includes the Recent sign-ins or All
Safe Links clicks launchers or their dialogs. The sections below describe the
retained services and their earlier modal interface. Graph-backed email and file
investigations remain available.

The timeline's **Recent sign-ins** button queries Microsoft Graph using server-side
credentials. By default it reuses the Entra sign-in app. To use a separate app,
set all three `MicrosoftGraph:TenantId`, `MicrosoftGraph:ClientId` and
`MicrosoftGraph:ClientSecret` values (`GRAPH_TENANT_ID`, `GRAPH_APP_ID` and
`GRAPH_APP_SECRET` in development `.env`). Partial explicit settings never borrow
missing values from the sign-in app. This also allows Google investigator login
with a Microsoft data connection. Set `MicrosoftGraph:Enabled=false`
(`GRAPH_ENABLED=false`) to disable it. The button is hidden when this connection
is disabled or unconfigured; Adlumin investigations remain available.

No directory lookup is needed. In **Entra → App registrations → the data app → API
permissions → Add a permission → Microsoft Graph → Application permissions**:

1. Add **AuditLog.Read.All** and grant tenant-wide admin consent.
2. Optionally add **Policy.Read.ConditionalAccess** with admin consent to include
   applied Conditional Access policy details. The basic query works without it.

Directory Reader is an Entra role, not the required application API permission.
Neither that role nor Directory.Read.All/User.Read.All is needed for this query.
The app permission allows tenant-wide audit-log reads, so the existing
Bifrost.Investigator role remains required for every call. Microsoft requires
Entra ID P1 or P2 to download sign-in logs; retention and licensing can limit
available records and risk details.

Enter the exact Entra user principal name (UPN). A unique matching account in the
current Microsoft evidence is prefilled for review; a bare username is not guessed into a
tenant domain. The button opens a sign-in overview modal, with an independent lookback of one
hour to seven days, or a custom date/time window (initially the investigation's window). Each refresh queries
through the current time, filters userPrincipalName exactly and requests the
v1.0 auditLogs/signIns endpoint.
Microsoft documents this endpoint for interactive and successful federated user
sign-ins; it is not a complete workload-identity activity feed.

The modal shows a stacked time histogram, outcome totals, applications, source
IPs and IPinfo network/country context. Click an interval, application or IP to
filter the newest-first list. The **Only outside our network** switch at the top
filters the entire overview: chart, totals, applications, IPs and event list. It
uses the source IP ranges saved on Connections, excludes unknown source IPs,
and combines with outcome, application, IP and interval filters. The switch stays
on through refreshes and reopening the modal; turn it off or choose **Clear filters**
to restore all loaded sign-ins. The investigation timeline has the same switch
for events with a known public source IP. All timestamps use the browser's local timezone. Code
70016 remains **Authorization pending**, separate from unsuccessful attempts.
Missing outcomes and source IPs stay unknown. Counts describe returned Graph
records; partial results are explicitly labeled and cannot establish a complete
sign-in history. Current IPinfo context is not a historical location or risk verdict.

Graph queries do not append to or change the Adlumin investigation timeline.
Within the modal, the same native Microsoft sign-in ID and account is shown once
with **Microsoft Graph + Adlumin** provenance when matched in the investigation's
evidence. Matching never uses ingestion IDs, correlation IDs, timestamps or IPs.
**View evidence** exposes each source's facts and unchanged JSON. Outside-network
flags survive if either source reports one; the source-specific facts explain it.
Adlumin matches cover only the loaded investigation's evidence, even when the
modal uses a wider lookback.

Closing and reopening retains the loaded overview without another API request.
**Refresh sign-ins** replaces it with a fresh query; no results from different
windows or accounts are mixed. Closing during a query cancels it. The display
starts with 50 rows and **Show more sign-ins** reveals the rest of the loaded
result. The histogram and summaries count all returned sign-ins in the selected network
scope, while list filters can narrow the individual rows further.

The POST endpoint requires the investigator role and antiforgery protection.
Tokens and secrets stay on the server; HTTP logging and redirects are disabled.
Pagination is restricted to the same Graph endpoint, capped at four pages and
1,000 scanned records, with 4 MiB per response, 8 MiB total retained input and a
120-second overall Graph deadline. Token acquisition retains a 15-second timeout;
each sign-in page has 60 seconds. The browser allows another 30 seconds for IP
enrichment and response delivery, and shows a still-loading notice after 15 seconds.
Closing the modal cancels the request. Timeouts identify authorization, the sign-in
page, or the overall deadline, and retain earlier pages as explicitly partial results.
A live seven-day query took 17.2 seconds in this tenant, exceeding the former
15-second per-request limit. Account and date filters remain on every initial query,
as [Microsoft recommends for sign-in queries](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0).
Permission failures, throttling, malformed responses
and incomplete paging show a notice without removing existing evidence. Live
Graph requests are disabled in the fictional demo.

References: [signIns permissions and query contract](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0),
[sign-in licensing and fields](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0).

### All Safe Links clicks

The **All Safe Links clicks** button beside Recent sign-ins opens a separate
Microsoft Defender history view, using the same server-side Graph connection.
It queries `UrlClickEvents` through Graph `POST /v1.0/security/runHuntingQuery`
for an exact UPN and a preset lookback or custom date/time window up to seven days. There is no blocked-only
or threat-only filter: allowed, blocked, overrides and unfamiliar action values
all remain visible. The action selector defaults to **All actions**.

In the Graph data app's Entra registration, add **Microsoft Graph → Application
permissions → ThreatHunting.Read.All**, then **Grant admin consent**. This is
separate from `AuditLog.Read.All`; Directory Reader does not provide it. The
tenant needs Defender for Office 365 advanced hunting available and Safe Links
click tracking enabled. A permission or service failure is shown as unavailable,
never as a successful zero-click result.

Rows show local time, a URL preview as inert text, workload, action, threat verdict,
warning click-through evidence, source IP and network context. Expand Click
evidence for the full URL, redirect chain, network message ID, report ID and original
record. These are **click-time** verdicts, not a current URL reputation lookup.
A URL initially allowed can appear as allowed even if it was blocked later.
No later verdict is inferred or fetched. Records sharing a report ID remain
separate because a block and a warning override can share that ID.

Each row now tells a short **click story**: the account clicked a URL in an email
from the reported sender, with the reported subject. One additional hunting
query reads `EmailEvents` for the loaded message IDs and exact recipient address,
looking up to 30 days before the query's end so messages older than the click
window can match. It uses the same `ThreatHunting.Read.All` permission; no mailbox
body access or extra permission is needed. The latest available processing record
per message/recipient supplies the From header, display name, subject, recipient,
Return-Path, internet message ID, delivery metadata and email event time.
Tracking parameters and long text are shortened in the sentence; the complete
URL and subject remain in Click evidence and the separate provider records.

The original click and related email remain separate evidence. Sender headers
are reported values, not verified identities. Source IPs and click-time verdicts
still come only from the click. Related email records are rechecked against the
requested message IDs, recipient and time range; ambiguous matches stay unknown.
Missing context, alias/shared-mailbox mismatches, Drafts/Sent clicks and exhausted
retention do not remove a click or fabricate sender/subject details. If the email
query fails or times out, already loaded clicks survive with an enrichment notice.
Both queries share the 120-second deadline and each retains the 8 MiB response cap.

This view stays separate from the Adlumin timeline and behavior totals to avoid
double-counting overlapping sources. The outside-network switch uses only the
reported client IP, and internal/private IPs reuse the existing lookup exclusions.
Coverage depends on tracking, available retention and the requested window.
The service retains at most 2,000 records with an explicit partial-result notice
when an additional row is returned; shorten the lookback in that case. Requests
have a 120-second deadline, an 8 MiB response cap, no automatic retries or redirects,
and cancel when the modal closes. Tokens and credentials stay server-side.

References: [Graph hunting permissions and API](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0),
[UrlClickEvents fields and coverage](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table),
[EmailEvents sender and subject fields](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table),
[Safe Links click tracking](https://learn.microsoft.com/en-us/defender-office-365/safe-links-about).

### Google Workspace evidence

Google Reports activities forwarded by Adlumin receive **Google Workspace**
product labels and readable action titles. Sign-in details distinguish successful
login, failed login, reauthorization, challenge and verification events. The
inspector shows reported challenge methods/results and suspicious flags without
inferring that MFA is disabled or the account is safe. A passed challenge is not
treated as a completed successful sign-in.

Drive records expose file title/ID/type, owner, visibility, sharing target and
permission changes when supplied. Admin activities distinguish the actor from the
affected user or group. OAuth records expose application, client ID and scopes.
Parameter handling preserves boolean false, large numeric identifiers and lists;
arbitrary parameters and nested message values remain in the raw record.

Multiple events remain one original Reports activity, with numbered event facts
and no combined outcome. The inspector displays up to 12 events/list entries and
explicitly notes additional details in the raw record. Native id.time drives the
timeline, processing time is separate, and both display locally. Valid source IPs
join the existing IPinfo enrichment; a tenant domain is not inferred to be a device.
Explicit Adlumin detections and reported textual severity are preserved.

These mappings follow the supplied reauthorization record and the official
[Google login events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login),
[Drive events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive),
[admin user events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings),
and [OAuth events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token).
This uses the existing Adlumin connection; no direct Google API access is added.
Unrecognized event names are made readable while their original name remains in
the inspector. Flattened fields take precedence over embedded message_raw/content
JSON, which uses the existing 1 MiB parsing bound.

The default cap is 10 page requests per source across all daily windows
(configurable from 1–20). An investigation
also stops at 5,000 matched records or 32 MiB of raw matched evidence, and each API
response is bounded to 16 MiB. Limit notices distinguish record count from byte size,
report retained records/bytes, and identify any later sources that were not queried.
The timeline renders 100 rows per page; paging does not make another API query.
Counts, charts, relationship filters and source/outside-network filters use all
retrieved events. Original JSON remains available for every record. Without
JavaScript, the first 100 events are shown with an explicit paging notice.
Caps, repeated pages, missing continuation tokens,
unknown schemas and provider failures produce visible completeness notices.
Use a shorter window when results are partial. No data is stored in a database.

### IP reputation

Apple iCloud Private Relay is identified locally using
[Apple's official egress CSV](https://mask-api.icloud.com/egress-ip-ranges.csv).
Matching IPv4 and IPv6 addresses display **Apple iCloud Private Relay** in
Connected evidence, timeline rows, IP network context, IP investigations and the
Microsoft sign-in/click dialogs. Custom network names, outside-network classification,
event severity and the five threat-list checks retain their independent meaning.
Apple range membership is network identification, not a threat or trust verdict.

The feed refreshes daily without an API key or sending investigated IPs to Apple.
Connections shows feed health, range count and download time. Apple's own **Refresh**
button and **Refresh all enabled sources** use a five-minute manual cooldown. The last good
copy persists under `Storage:DataDirectory/ip-context`.
Cached investigations are reclassified when reopened. The loader
limits the feed to 32 MiB / 500,000 CSV rows and indexes ranges by prefix for fast
IPv4/IPv6 lookups. `ApplePrivateRelay:Enabled=false` disables this identification.
The current feed does not establish historical routing or the user's original IP.

Investigations check downloaded [Spamhaus DROP IPv4/IPv6](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
and [blocklist.de](https://www.blocklist.de/en/export.html) lists locally, plus
[IPsum level 3](https://github.com/stamparm/ipsum) (at least three upstream lists),
and [FireHOL Level 1](https://iplists.firehol.org/firehol_level1.html). The catalog also
includes four [X4B VPN/datacenter lists](https://github.com/X4BNet/lists_vpn), with
separate IPv4 and IPv6 checks for each, and [TweetFeed IPs](https://github.com/0xDanielLopez/TweetFeed).
All ten lists appear in the collapsed Matched X/Y summary and expanded per-list
checks. X4B matches identify VPN or hosting infrastructure, not malicious activity;
TweetFeed supplies community-reported IP indicators from its 30-day blocklist. Matches
appear in the timeline and IP network context; IP Investigation also shows a
reputation summary when Adlumin returns no events. Sources, matched CIDRs, dates,
and stale copies remain visible. A no-match is never a safe verdict, and current
intel is not evidence of historical reputation. Original event severity and raw
records are preserved. Local checks also cover configured internal public IPs;
external reputation checks skip internal, private and special-use addresses.

The selected event summary shows **IP Reputation Lists:
Clear** or **Matched**. Clear applies only to the checked public IPs in loaded
evidence when all enabled lists are current and none match. Incomplete coverage,
disabled checks and private-only evidence have separate labels. A match in any
list takes precedence, including a retained stale match. IP network context is
at the top of the inspector's Evidence tab, with each IP's names, list results and
IPinfo data grouped together. Per-IP blocklists start collapsed as **IP Blocklists:
Matched X/Y**, counting matching lists rather than individual indicators. Expand
to inspect each list and its match evidence; incomplete coverage gets a compact
status, while private addresses show Not applicable. Each enabled list shows Clear in teal, Matched in
coral, or an explicit stale/unavailable/refresh-failed status in amber. Matched
rows retain stale-copy warnings, CIDRs, source attribution and dates.
Matched IPs in Connected evidence and All related entities use orange-yellow
text, borders and graph links, with an IP list match label and source names
on hover. The warning remains visible when the IP is selected or filtered.

Connections shows source health, indicator counts, attribution, an on/off switch and
an individual **Refresh** button for each downloaded source. **Refresh all enabled sources**
updates the enabled feeds together. Turning a source off excludes its matches and
checked-list count and stops new scheduled/manual downloads. An already running download
is discarded if its source is off when the result arrives. Saved copies are retained for re-enablement.
The local Bifrost list has a check toggle but no download button; turning its checks off
does not change its entries or public EDL feed.

Choices persist in `Storage:DataDirectory/ip-feed-settings.json` and survive restarts
and application updates. Reopen a cached investigation to apply the current sources
without fetching its Adlumin records again. Per-provider configuration flags supply
the initial defaults; saved per-list choices take precedence. The server-wide
`IpReputation:Enabled=false` and `ApplePrivateRelay:Enabled=false` switches remain hard
limits and cannot be overridden from Connections.

Background refresh checks Spamhaus and FireHOL hourly,
blocklist.de and TweetFeed every 30 minutes, IPsum every six hours, and X4B daily.
Manual refresh has a five-minute minimum interval (15 minutes for TweetFeed).
Source publication and download
ages both matter: Spamhaus, IPsum and FireHOL become stale after 48 hours;
blocklist.de and TweetFeed after six hours. X4B becomes stale 48 hours after its
last download; its raw files have no publication timestamp, so this remains
unreported rather than being replaced with the download time. TweetFeed's
`Updated` header takes precedence over HTTP `Last-Modified`.
Missing or failed sources make no-match coverage incomplete. Valid downloaded
copies are atomically saved under `App_Data/reputation` and survive restarts;
failed updates retain the previous copy. Files retain the original data and
Spamhaus copyright/metadata. The importer bounds downloads to 5 MiB and 250,000
rows, accepts valid duplicate indicators without double counting, and uses fixed
HTTPS source URLs with redirects disabled. Demo mode never downloads sources.

Server settings under `IpReputation` include `Enabled`, `Spamhaus`, `BlocklistDe`,
`Ipsum`, `Firehol`, `X4BVpn`, `X4BDatacenter`, and `TweetFeed`, all enabled by
default. Each X4B setting controls both address families. Disable a source when its coverage
or terms do not suit a deployment. Aggregators overlap other sources, so multiple
matches are not necessarily independent reports. FireHOL includes unallocated/bogon
ranges; membership does not prove observed abuse. These feeds need no API keys.

**Check AbuseIPDB** is an explicit per-IP action using the server-side
`AbuseIpDb:ApiKey` setting. Local development accepts `ABUSEIPDB_API_KEY` or the
existing `ABUSEIPDB_API` in `.env`. [AbuseIPDB's CHECK API](https://docs.abuseipdb.com/#check-endpoint)
returns its community confidence score, report and reporter counts, last report,
ISP, usage type, domain, country and Tor flag for reports within 90 days. No reports
are submitted. Keys use a request header and never reach the browser. Successful
results are cached in bounded server memory for **12 hours** (cleared on restart);
errors are cached for five minutes and rate limits impose a shared cooldown.
Requests are serialized, time out after 12 seconds, and responses are limited to
1 MiB. Internal ranges are rechecked before using the cache or contacting the API.
Authentication, investigator role, POST antiforgery and strict IP validation protect
lookup and refresh actions. Coverage and provider failures remain explicit.

### User behavior

**Sign-in logs** appears below Connected evidence and User behavior, spanning the
workbench width and collapsed by default. Expand it for a dense, sortable table of
date, user display name, username, application, status, sign-in error code, source
IP, reported location, client app, operating system and browser. It uses only the
Adlumin evidence already loaded; expanding, sorting and paging make no provider
requests. Missing fields display `—`. Times use the browser's local timezone.
The table includes matching authentication actors, preserves pending/blocked
outcomes and groups exact native Microsoft sign-in IDs while retaining originals.
Timeline filters do not hide its rows. Selecting a row clears timeline filters,
reveals the matching timeline page and entry, and loads its original evidence in
the inspector. The table shows up to 100 rows per page and preserves partial-data
notices; an ambiguous bare username requires a full identity.

IP addresses in the event inspector's evidence fields and network context are
clickable. A confirmation shows the selected address; **Yes, investigate IP**
leaves the current page and runs an IP investigation in the same tab, preserving
the exact start and end of the loaded evidence. Cancel or Escape keeps the current
investigation. The normal authorization, antiforgery and IP validation still apply;
raw JSON remains unchanged and inert.

User Investigation replaces the time histogram with selectable counts:
authentications, web browsing, email sends, sharing actions, file opens, deletions, downloads, uploads, edits and
Microsoft Safe Links clicks.
This first view summarizes **observed Adlumin evidence**, not complete mailbox or
file totals. Counts follow source, network, entity and record-type filters across
all retrieved pages. Selecting a category filters the timeline; selecting it again
or clearing filters restores the scope. Partial investigations remain labeled.

Only recognized authentication records, explicit Microsoft 365 operations and Google Drive events are mapped. The
reported actor must match the searched identity (case-insensitive full identity,
or an exact username/local part for a bare username search). Recipients, mailbox
owners, affected users and file owners do not establish who acted. Explicit failed,
partial and unrecognized Microsoft outcomes are excluded from completed mail/file
actions; missing outcome fields remain recorded actions. Safe Links counts click
audit records, including blocked and pending clicks. Google side effects marked primary_event=false are excluded.
Sharing includes grants, invitations and link creation, not proof of recipient access.

**File opens** filters to Google Drive `view` / `preview` and Microsoft OneDrive or
SharePoint `FileAccessed` / `FileAccessedExtended` / `FilePreviewed` records for the
searched actor. The timeline shows document names or reported IDs and distinguishes
views, previews and continued access. Select a record for its document ID, location,
actor and timestamp, then **Investigate file** to follow that document. Known folders,
site pages, Google side effects and explicit unsuccessful results do not count as opens.
Downloads, edits and sharing are separate categories. Counts are recorded activities,
not unique documents or the number of times a person deliberately opened them.

Coverage depends on the Google Workspace and Microsoft audit records ingested by
Adlumin; an absent record does not establish that a document was never opened.
Microsoft access and preview records can include background activity or browser
prefetch, and repeat access can be suppressed or grouped. See the
[Microsoft audit activity definitions](https://learn.microsoft.com/en-us/purview/audit-log-activities#file-and-page-activities)
and [Google Drive audit events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive).

Counts represent audit records per category, not unique files, messages or clicks.
Known native audit IDs count once across duplicate feeds; every original remains
available in the drilldown. Records without a native ID stay separate. A multi-event
Google record can contribute once to each recognized category. Zero means none
observed in the retrieved evidence. Other investigation types retain the time chart.

**Authentications** filters recognized Microsoft sign-in/audit login records and
Google login, failure, challenge and verification records for the searched actor.
It includes unsuccessful, pending and unknown outcomes; it is not a successful-login
total. Native sign-in or activity IDs deduplicate counts across feeds. This uses
loaded Adlumin evidence; the separate Recent sign-ins button still queries Graph.

**Safe Links clicks** recognizes Microsoft `TIUrlClickData` operations and
`ThreatIntelligenceUrl` record type 41 forwarded by Adlumin. Selection shows the
clicking account, URL host, reported block/pending/override action and native
`TimeOfClick` in local time. The inspector retains the full URL as plain text,
application, user IP, source message/service ID and unchanged raw evidence.
`UserIp` drives outside-network filtering; destination URLs and collector IPs
cannot substitute for a missing click source. Unknown action values remain unknown.
Repeated native audit IDs count once; separate click/override records remain
separate, even for the same URL or source message. Mail threat assessments, link
rewrites and phishing-simulation operations do not count as Safe Links clicks.
This audit feed covers block and override evidence, not all browsing or every
Safe Links click. No new Microsoft permission is required to summarize records
already available through Adlumin. See [Microsoft's URL time-of-click schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#url-time-of-click-events).

Direct provider audit/report APIs are the intended source for broader totals;
they are not connected to this summary yet. Microsoft Purview Audit Search through
Graph supports historical Exchange/OneDrive/SharePoint actions. Google Admin SDK
Reports supports Drive/Gmail audit and usage reports. Aggregate daily reports and
event-window counts must remain distinct, with their source, coverage and refresh
time visible. Do not add provider and Adlumin totals together.

For the future Microsoft integration, the scoped application permissions are
`AuditLogsQuery-Exchange.Read.All`, `AuditLogsQuery-OneDrive.Read.All`, and
`AuditLogsQuery-SharePoint.Read.All` with admin consent; see the
[Purview Audit Search API](https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0).
Google audit queries use `https://www.googleapis.com/auth/admin.reports.audit.readonly`;
daily usage reports use `https://www.googleapis.com/auth/admin.reports.usage.readonly`.
These are separate from the existing Graph sign-in permissions. Tenant availability,
licensing, audit latency and retention still need verification before relying on totals.

### Named networks

Open **Connections → Named networks** to add a CIDR, a custom name and an
**Internal** or **External** classification per row, then select **Save network ranges**.
For example, `205.124.110.0/24` can be named `DMZ Network` and `10.101.0.0/16`
can be named `District Office Network`. Names apply to private and public IPv4
and IPv6 addresses. Internal means part of your expected network, even when the
range is publicly routable. External names remain outside your network and
retain normal public IP enrichment. The most specific matching CIDR wins for
both name and classification, allowing a named subnet inside a larger range
or an explicit External exception within an Internal range.

Existing string-only lists load as Internal ranges named `Internal Address`;
saving converts them to a versioned list without losing ranges. New deployments start with
an empty list and an explicit setup warning. Network assessment and public IPinfo
lookups remain unavailable until this organization configures its ranges. An
existing saved list is preserved and takes precedence over defaults.

IPv4 and IPv6 CIDRs are
supported; use network addresses with host bits cleared. The editor validates the
entire list and rejects duplicate CIDRs, empty names, malformed ranges or oversized
lists (128 rows, 80 characters per name). Edits require the existing **Bifrost.Investigator** role and antiforgery
protection. Anonymous demo users can view but cannot save these settings.

The timeline adds an amber **Outside expected networks** label when an event's
reported public source IP does not match an Internal range. **Only outside our network** covers
sign-ins and activity: Entra directory audit initiator IPs, Microsoft 365 client
IPs (sender IP for email threat records), Google Workspace activity IPs, and firewall
connection source IPs. It never substitutes destination, NAT, inventory or unrelated
IPs for a missing source. Unknown, private and special-use sources are excluded.
The inspector shows the custom name, classification and matching CIDR or explains
an unknown/non-public assessment. Names also appear in connected IPs, IP Investigation,
Recent sign-ins and Safe Links context. The Recent sign-ins modal remains limited to authentication events.

Directory audit activity remains activity, including app consent and permission
changes. Its reported IP is evidence of the audit activity, not proof of a device's
location or sign-in origin. Severity and detection status remain the source's
evidence; network membership is not a safety or threat verdict.

Deduplicated sign-ins remain highlighted if either source reports an outside IP;
the source selector preserves each source's own assessment. Counts and filters
operate on the merged event. Re-run an open investigation after changing the
list. Graph requests from an older investigation are rejected if the saved list
has changed, preventing mixed network settings in one timeline.

Changes apply without a restart and survive restarts in
**App_Data/authentication-networks.json**, relative to the application's content
root (`src/Bifrost` during local development). The file is outside the web root,
ignored by Git and excluded from publish output. Preserve/back up this file
during deployments. For IIS, grant the app-pool identity Modify access to this
App_Data directory only. A failed save leaves the active list unchanged; stale
edits are rejected. Unreadable saved settings produce an explicit network-check
warning and can be repaired in Connections. `AuthenticationNetworks:ExpectedCidrs`
in appsettings.json supplies defaults only until a saved list exists.

### IPinfo Lite enrichment

Set `IPINFO_API_KEY` (or the existing `IPInfo_API`) in the root .env, or configure
`IpInfo:ApiKey` through User Secrets/server configuration. Investigator authorization
protects all live investigations. No new frontend credential or public lookup
endpoint is added. Sample investigations never call IPinfo.

Adlumin investigations and Graph sign-in results display matching custom network
names, separate from the provider's ISP/ASN name. Entries classified Internal
keep the **Internal Address** status. Other RFC1918 IPv4 and unique-local IPv6
addresses are labeled **Private IP address**. Both are classified locally and skip
IPinfo, even when a previous lookup is cached. Configured internal ranges take
precedence over private classification. List changes apply on the next search;
if the list cannot be loaded, public lookups are skipped with an explicit notice.

After retrieving evidence, BIFROST sends only unique external public IP addresses
to the fixed `https://api.ipinfo.io/batch/lite` endpoint using a server-side Bearer
header. Private, loopback, link-local, shared-address, multicast, documentation
and other special-use ranges are excluded; IPv4-mapped IPv6 is normalized before
checking. This conservatively excludes special protocol blocks even when they
contain individual public exceptions. IPv6 lookups are limited to global unicast
2000::/3 excluding special-use blocks.

The graph and inspector display internal/private labels; the Graph sign-in modal
uses the same classification. Other special-use addresses retain a distinct
non-public label rather than being called private. The graph adds country/network
labels for external addresses while retaining IP filtering. The inspector
shows country, continent, network, ASN, network domain and lookup time, with IPinfo
attribution. Enrichment stays separate from original JSON and event severity.
These are current lookup results, not historical location or proof of ownership.
Lite does not include city coordinates, VPN/proxy classification or reputation.

Successful entries are cached in process for 24 hours, with a 2,048-entry bound.
Each investigation makes at most one batch of 100 uncached IPs, prioritizing the
most frequent addresses. There is an eight-second timeout, a 1 MiB response bound,
no redirects, no retries, and no request logging for this client. Missing results,
limits and provider failures have separate enrichment notices and per-IP status;
the retrieved event evidence remains usable. Failed lookups are not cached.

Verification: 95 checks passed, including Lite response mapping, canonical IP
deduplication, private/special-use exclusions, cache reuse, bounded/partial/error
responses, cancellation and authorization guards. A signed-in live investigation
returned 169 records and enriched its public addresses without provider warnings;
the school IP resolved to Utah Education Network / AS210. See the official
[Lite schema](https://ipinfo.io/developers/lite-api) and
[batch API](https://ipinfo.io/developers/batch-enrichment-api).

## IIS deployment

Investigators can maintain a [managed IP blocklist](docs/ip-blocklist.md) using
manual entry or the action in an IP investigation. Its public, read-only EDL
endpoint is `/feeds/blocklist.txt`, containing only addresses. Private notes stay
inside Bifrost. Investigations check this list alongside the external reputation
feeds. Production stores the addresses and notes under the permanent data
directory; they are preserved across application updates.

For an interactive installation, use [Install-Bifrost.ps1](deploy/Install-Bifrost.ps1)
from an extracted publish bundle in elevated **64-bit Windows PowerShell 5.1** on
Windows Server 2019 or later. It prompts for hostname/certificate, Entra and
Adlumin credentials, provisions IIS and protected storage, and deploys with a
health check. Have production DNS and a trusted HTTPS certificate ready first.
See the [installation guide](docs/iis-deployment.md#interactive-installation)
for prerequisites, Entra callbacks, migration and future GitHub deployments.
The installer and its supporting scripts are included in new CI artifacts.
For optional on-premises remediation, the installer can use an existing gMSA and
offer OU delegation through [Grant-BifrostAdPermissions.ps1](deploy/Grant-BifrostAdPermissions.ps1).
The helper also runs independently; see [AD delegation setup](docs/user-remediation.md#delegate-the-user-ou).

For manual provisioning:

First check the actual Windows Server:

~~~powershell
dotnet --list-runtimes
~~~

Install a supported **.NET 10 Hosting Bundle** matching the server architecture,
including ASP.NET Core Module V2. The workstation's installed runtime does not
establish what is installed on the server.

~~~powershell
dotnet publish src/Bifrost/Bifrost.csproj -c Release -o artifacts/publish
~~~

The generated web.config uses ASP.NET Core in-process hosting. Deploy the
published directory to a dedicated IIS site at its hostname root. Use an x64
application pool, **No Managed Code**, and the normal integrated pipeline.
Enable IIS Anonymous Authentication so ASP.NET Core can perform OIDC sign-in;
do not enable IIS Windows Authentication for this app.

Bind HTTPS with a trusted certificate. Grant the app-pool identity read/execute
access to the deployment folder. Configure durable Data Protection key storage
for that identity per Microsoft's IIS guidance so cookie keys survive recycling.

Supply production settings through restricted server configuration or a secret
store integration. For environment variables, use double underscores:

| Variable | Value |
| --- | --- |
| ASPNETCORE_ENVIRONMENT | Production |
| Authentication__Provider | Entra or Google |
| Authentication__AllowLocalDemo | false |
| Organization__Name | Optional organization label |
| AzureAd__TenantId | Tenant GUID, for Entra login |
| AzureAd__ClientId | Client GUID, for Entra login |
| AzureAd__ClientSecret | Secret value, for Entra login |
| GoogleAuthentication__ClientId | OAuth web client ID, for Google login |
| GoogleAuthentication__ClientSecret | OAuth client secret, for Google login |
| GoogleAuthentication__AllowedDomains__0 | Allowed Workspace hosted domain, for Google login |
| GoogleAuthentication__Investigators__0 | Allowed investigator email, for Google login |
| MicrosoftGraph__Enabled | true or false; defaults to true |
| MicrosoftGraph__TenantId | Optional separate Microsoft data app tenant GUID |
| MicrosoftGraph__ClientId | Optional separate Microsoft data app client GUID |
| MicrosoftGraph__ClientSecret | Optional separate Microsoft data app secret |
| GoogleDrive__ServiceAccountPath | Absolute path to the Google Drive service-account JSON key |
| GoogleDrive__DelegatedUser | Initial Workspace account for file-owner discovery |
| GoogleDrive__OwnerDomains__0 | Workspace domain eligible for file-owner delegation; add indexed entries for secondary domains |
| Adlumin__TenantId | Adlumin tenant ID |
| Adlumin__ApiKey | API key |
| Adlumin__PaginationMode | Verified contract: Page or Scroll |
| IpInfo__ApiKey | Optional IPinfo Lite API key |
| AllowedHosts | Exact production hostname |

Restart the pool after configuration changes. User Secrets are not loaded in
Production. Restrict access to secret-bearing server configuration and track
client-secret expiry. Keep development settings disabled even on an internal
server. The application is not configured for an arbitrary additional reverse
proxy or subpath deployment.

Verify that an unauthenticated visit redirects to the selected provider, an
unauthorized user cannot investigate, an authorized investigator can search, and sign-out ends
the local session. Then compare a narrow live investigation with the Adlumin
console before broadening the time range.

## Checks and structure

~~~powershell
dotnet run --project tests/Bifrost.Checks
node tests/sign-in-evidence.checks.cjs
node tests/sign-in-patterns.checks.cjs
node tests/sign-in-loading.checks.cjs
node tests/timeline-pagination.checks.cjs
node tests/user-behavior.checks.cjs
node tests/user-sign-in-logs.checks.cjs
node tests/safe-links-modal.checks.cjs
node tests/time-range.checks.cjs
node tests/investigation-navigation.checks.cjs
node tests/shared-document-phishing.checks.cjs
node tests/ip-reputation.checks.cjs
dotnet build Bifrost.slnx -c Release
~~~

The small executable check suite covers normalization, raw evidence, input
validation, both pagination modes, repeated/oversize pages, retry/timeout and
partial failures, production authentication requirements, an offline OIDC/PKCE
challenge, role enforcement with a signed test token and cookie, and antiforgery.
The role check exercises the actual configured token handler: Microsoft.Identity.Web
replaces the default handler, so inbound mapping must also be disabled on that
instance to preserve the roles claim. The suite uses fake API responses and fixed
OIDC metadata, never real tenant credentials.
Organization checks cover Google-only login, verified Workspace investigator
allowlisting, separate cookie names, PKCE challenges, optional independent
Microsoft credentials, provider-specific identity hints, and empty network defaults.
The Node self-check exercises the browser's actual sign-in merging code, covering
identity matching, source filters, preserved originals, counts and refreshes. It
uses only built-in Node modules; the application has no Node runtime dependency.

- `src/Bifrost/Pages`: Razor pages and shared timeline/inspector partials.
- `src/Bifrost/Services`: Adlumin client, normalization, demo data and orchestration.
- `src/Bifrost/Models`: event model, configuration and authentication startup guard.
- `src/Bifrost/wwwroot`: local CSS, JavaScript and bridge mark.
- `tests/Bifrost.Checks`: contract and security self-checks.
- `DESIGN.md`: visual decisions.

No remediation, SIEM ingestion, database, Graph directory-profile lookup, investigation
persistence or audit store is included. Entra app credentials, interactive sign-in,
denial of users without the investigator role, access with an assigned role,
live Adlumin detections/account matching, and firewall pagination have been verified.
A signed-in one-hour investigation returned 930 matching records with no provider
warnings, including endpoint audit activity; timeline selection and raw evidence
inspection were checked in the browser. A seven-day investigation returned 2,180
matches before the former 16 MiB evidence cap, with an explicit partial-result notice.
After increasing the evidence budget to 32 MiB and paging the timeline, the same
24-hour user investigation returned 4,170 events without completeness warnings.
Desktop/mobile paging, filtering across all records, and original JSON inspection
were verified; 260 automated checks passed.
A query that reaches a page, time, or evidence-size limit is explicitly partial;
zero returned matches do not establish a complete absence of activity.
Full-window result completeness, additional Adlumin sources, and deployment to
an actual IIS server still require environment acceptance testing.

References: [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect),
[Microsoft Entra web authentication](https://learn.microsoft.com/en-us/entra/msidweb/getting-started/quickstart-webapp),
[app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps),
[IIS hosting](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/?view=aspnetcore-10.0),
[Adlumin detections](https://developer.n-able.com/adlumin/reference/get_detections),
[Adlumin firewall](https://developer.n-able.com/adlumin/reference/get_firewall).

## User remediation

User Investigation includes optional password reset, account enable/disable (including Google suspension/re-enablement) and cloud session revocation. See [user remediation setup](docs/user-remediation.md) for the separate Remediator role, Graph permissions, Google delegation, gMSA setup and audit behavior. The feature defaults to disabled; AD support defaults to enabled when remediation is configured.

File, Email, Device, IP and URL investigations use the same review/confirm/results approach in a movable Response & Remediation panel. File sharing and eligible Google ownership changes, mailbox moves, SentinelOne/Defender isolation, and managed IP/URL EDL changes have separate verified targets and audit results. Configure remote providers under Settings → Response & remediation; new remote write switches default to off. See the [implementation plan](docs/investigation-response-plan.md) and [provider permissions, setup and limits](docs/investigation-response.md).

Email Investigation also supports exact domain searches, raw header viewing, a safe text preview and on-demand Exchange Online message tracing. See [email investigation setup and permissions](docs/email-investigation.md).
