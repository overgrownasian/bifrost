# Direct iboss log lookups

User and URL Investigations can load iboss reporting logs alongside Adlumin.
This is an optional data connection. Log lookups are read-only; investigators can
also explicitly submit URL recategorization requests. It uses Bifrost's existing
Adlumin-enabled investigation workflow; enable Adlumin before using live searches.

## Configure development or IIS

1. Sign in with `Bifrost.Admin` and `Bifrost.Investigator`.
2. Open **Settings → Data connections → iboss**. Enable log lookups.
3. For **API token**, choose **Replace**, then paste the **API Token** from iboss's
   credential dialog, without the `Bearer` prefix. Bifrost sends
   `Authorization: Bearer <API Token>`. The **API Username** is not used by this
   connection and must not go in Account ID. The token needs reporting/URL-log
   read access; it is stored encrypted and never returned to the browser.
4. Keep **Cloud API hostname** as `api.ibosscloud.com`, unless iboss supplied a
   different cloud API hostname for your deployment. Enter a hostname, not a URL.
5. Leave **Account ID** empty when the token exposes exactly one account. If several
   accounts are visible, enter the intended account's numeric `accountSettingsId`.
6. The primary reporting node is discovered automatically. Use **Reporter hostname
   override** only when choosing between multiple reporters or explicitly verifying
   a reporter outside the cloud domain. The API token will be sent to that HTTPS host.
7. **Save data connections**, then **Settings → System → Restart Bifrost**.
   Return to Data connections and select **Test iboss connection**.
8. Run or refresh a User or URL Investigation. Sources load independently and iboss
   pages appear as they arrive. The source-status row marks provisional counts and
   partial results. Navigation preserves the search for 30 minutes, including work
   still running. Repeating the same search reuses a capture started within five
   minutes. **Refresh evidence** starts a new capture; if that identical search is
   already loading, it reconnects to the running search instead of duplicating it.
   A server restart clears this memory cache. Email, file, device and IP searches
   keep their existing loading behavior.

The connection test checks account/cluster discovery, reporter access and a
one-row log query over the last minute. It does not change policies or accounts.
Errors omit response bodies and secrets. `401` generally indicates token access or
expiry; `403` indicates reporting/session access; `422` can indicate reporting
subscription or query support. Compare these with the permissions on your iboss credential.

`.env` supports `IBOSS_ENABLED`, `IBOSS_DOMAIN`, `IBOSS_API_KEY`, `IBOSS_SUBSCRIPTION_KEY`, `IBOSS_ACCOUNT_ID`,
`IBOSS_REPORTER_HOST` and `IBOSS_MAX_PAGES` for **first startup only**. Once Settings
has been initialized, its saved values take precedence, including empty credentials.
Adding a new `.env` key does not override that database. Development and IIS use
the same Settings UI; keep real credentials out of Git and synced diagnostics.
The existing `Iboss:ApiKey` storage key and `IBOSS_API_KEY` bootstrap name are
retained for compatibility; their value is the API Token. Previously saved
credentials are preserved when the field label changes.

## Investigation behavior

- User searches match structured account identities. A username appearing in a
  URL, filename or description does not attribute that request to the user.
- URL searches use case-insensitive **contains** matching against web destinations,
  exposing the reported users, requests and allowed/blocked outcomes.
- Timeline/inspector enrichment includes reported category, user, source IP,
  destination URL, time and byte count, plus any other recognized iboss fields.
  They participate in Web Browsing, connected evidence and IP enrichment.
- Originals are labeled **iboss API**. If Adlumin also contains the same gateway,
  URL log ID, request timestamp and account, the timeline shows one entry with both
  originals available in the inspector. Without that full identity, records remain
  separate; matching URLs/times alone do not prove a duplicate.

Bifrost uses the filtered **v2 URL-log API** used by the iboss reporting console:
`GET /ibreports/web/log/url/v2/entries`, with `usernames` for user investigations
or `url` for URL contains searches, `startDate`/`endDate` as UTC Unix milliseconds,
`pageSize=500`, `sortBy=DATE`, and `orderAscending=false`. The response contains
`results`, `hasNext`, and an opaque `token`; subsequent pages use
`GET /ibreports/web/log/url/v2/entries/next?token=...`. The server filters before
paginating, including across log archives. Bifrost still verifies timestamps,
account attribution and literal URL contains matches locally. Out-of-window
rows are excluded with a notice. It does not silently fall back to scanning all
users if a reporter does not support v2.

Short usernames use a trailing wildcard (`alex*`) to include the bare name and
UPNs such as `alex@example.org`, without a leading wildcard. Local exact identity
matching excludes similar names such as `alex2`. The `DOMAIN\alex` format must
be searched explicitly; fully qualified searches retain their domain.

Lookups schedule the newest time windows first and publish each page as it arrives,
with at most four windows in flight. Results are sorted by event time even when
requests finish out of order.
Ranges up to 24 hours use one-hour windows (or the remaining shorter interval).
Longer ranges are divided into 24 equal windows, so a seven-day lookup uses
seven-hour windows. Each window uses its own cursor pagination. Boundary duplicates
are removed, and empty windows do not end the search.

Recorded Google search URLs show decoded search terms in the timeline summary and
the inspector's **Google search query** field. This applies to direct iboss logs,
Adlumin web logs and recorded link clicks, preserves the allowed/blocked outcome,
and does not fetch the URL or infer a query from a hostname alone.

The [SDK's older URL-log endpoint](https://github.com/ibossx/iboss-api-sdk/blob/main/docs/api/reporting-and-logs.md)
does not describe these filters. Its ISO time parameters were ignored by the
development reporter, so it is no longer used. The v2 contract was verified
against the reporting console's `Logs`, `UrlLogFilters` and `UrlLogSearch`
implementations and live read-only queries on December 8, 2026.

Default limits are 50 pages × 500 **filtered** rows, 90 seconds overall,
60 seconds per request, 5,000 retained
matches, 16 MiB retained raw evidence and 8 MiB per response. The page limit is
configurable from 1 to 200 and shared by all windows, including empty requests.
The time and evidence-size budgets are also shared across the whole lookup.
On a busy account, use a narrow custom window; raising
the page limit does not extend the time or memory limits. Limits, missing times,
repeated pages and provider failures produce partial-result notices while preserving
matches already collected. Counts represent loaded evidence, not complete history.
Sparse URL searches across the tenant can take longer than user-filtered searches;
the development tenant's 24-hour URL lookup needed about 27 seconds for its first
page and 39 seconds overall. The per-request timeout allows that query to finish
within the existing 90-second investigation budget.

## Implementation and maintenance

The integration uses **Bearer** authentication as directed by the supplied iboss
credential-creation screen. This differs from the SDK's documented `Token`
scheme. Account/cluster discovery and reporter session/XSRF handling follow the
SDK. Filtered queries and cursor pagination follow the reporting console's v2
contract described above. Native `logTime` values are Unix
milliseconds; native usernames, `urlLogEntryId` and category-name fields are
normalized alongside the SDK's field names. No username/password exchange is performed. All
requests are HTTPS GETs. Cookies stay within a lookup and are domain/path-scoped;
redirect following and HTTP request logging are disabled. An unapproved reporter
outside the cloud domain is rejected before sending the key.

Bifrost implements this HTTP/JSON contract in C# using the .NET runtime. The
TypeScript SDK is not installed, and no Node runtime or new package is required
on IIS. Track [upstream SDK changes](https://github.com/ibossx/iboss-api-sdk), iboss
API/token changes and .NET servicing. Automated checks use synthetic responses.
Bearer authentication, reporting access and bounded User/URL searches were also
verified against the development tenant on December 8, 2026. This does not verify
complete historical coverage. Validate each deployment with **Test iboss connection**
and a short live search.

## Request URL recategorization

Select a URL or iboss event and choose **Request iboss recategorization** in the
inspector. URL Investigation also has an action beside each matching destination.
Choose the exact observed URL, edit the contact email if needed, and enter the
reason for review. Only **Submit to iboss** sends the request.

Set **Recategorization subscription key** in **Settings → Data connections → iboss**.
This is the `subscriptionKey` used by the legacy API, separate from the API token.
It uses the existing encrypted, write-only Settings storage. It is optional for log
lookups. New installations can bootstrap it with `IBOSS_SUBSCRIPTION_KEY`; existing
installations must save it in Settings and restart Bifrost.

Bifrost submits once to `POST /ibcloud/api/cloudapi/categorizeUrl` on the configured
cloud host, using `Authorization: Token <API Token>` and its cloud session/XSRF
state. Discovery and reporting continue to use Bearer. The JSON body contains:

- `url`: the selected evidence URL; hostnames receive an `https://` prefix.
- `subscriptionKey`: the encrypted connection setting.
- `cloudNodeId`: the single primary SWG node discovered for the selected account.
- `email`: the editable contact email, defaulted to the signed-in investigator.
- `note`: only the investigator's reason, without an appended email address.

No SWG console lookup, category bitmap, or filtering-policy change is involved.
The legacy route and Token credential were verified with an explicitly authorized
live submission on December 8, 2026, based on an existing n8n workflow. The response
included `success: true`, `responseCode: 200`, `requestUuid`, `status: Complete`, and
`categoryNames`. Bifrost requires explicit success and a successful response code,
then displays the returned category and reference when provided. `Complete` does
not establish that a human approved recategorization. The response did not confirm
retention of the `note` field or promise an email notification. This endpoint is not
wrapped by the current SDK; verify compatibility when updating iboss.

Requests require Bifrost investigator authentication, a valid antiforgery token,
and an exact URL in that investigator's cached evidence. Credentials stay on the
server. Errors do not expose provider bodies. Submissions are never automatically
retried; after an ambiguous timeout, check iboss before submitting again.
