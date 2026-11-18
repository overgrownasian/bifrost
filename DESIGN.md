# BIFROST design direction

User Investigation's Sign-in logs uses the reference's compact, left-aligned
columns and thin row separators within the existing navy #0d1e2d surface, ice
#e4f1f8 text, muted #9bb0c1 metadata, cyan #65d9f1 controls and amber #f4bd69
unsuccessful outcomes. Segoe UI carries table values; Bahnschrift carries the
heading. A closed disclosure spans both columns immediately below Connected
evidence and User behavior. Keep a sticky header and horizontal scrolling for
narrow screens. Review: match the reference's evidence density, avoid decorative
cards, and preserve unknown/pending outcomes rather than inventing missing data.

Microsoft 365 sign-ins lead their existing timeline summary with the reported
authentication method and step result. Keep the navy panels, ice text and compact
Segoe UI evidence copy; no additional badges. Surface failed steps first in the
preview, retain the overall sign-in/Conditional Access outcome, and keep the full
step sequence in the inspector. Review: policy blocks must not hide password
failures, imply a correct password, or change the source's severity rating.

Device Investigation uses users -> investigated device -> IPs. Reuse the existing
navy panels, cyan controls, lavender user markers and teal/amber IP markers,
Segoe UI data and Bahnschrift headings. Keep node text left aligned and the device
centered. Review: the investigated device belongs only in the center; expanded
entities show users and IPs with record counts. User cards open User Investigation
for that account using the exact investigation start/end; IP cards filter events.
Keep the same cards, with an action-specific tooltip and accessible name.

URL Investigation keeps the compact search toolbar and existing navy #0d1e2d
panels, ice #e4f1f8 text, muted #9bb0c1 context, cyan #65d9f1 controls and amber
#f4bd69 outcomes. Segoe UI carries data; Bahnschrift carries section headings.
Layout: URL contains / time range; users -> queried text -> IPs; compact web
activity filters; a user table with request/click/outcome counts above the timeline
and event inspector. Everything is left aligned. Long URLs wrap and remain inert
text. Review: use recorded requests/clicks rather than implying every proxy tunnel
is a human visit; show unknown users and outcomes explicitly. Reuse the existing
selection/filter behavior instead of a new dashboard or a tall introductory panel.

iboss enrichment reuses the existing investigation layout: left-aligned action
and destination in the timeline, followed by user, method, categories and policy
group; ordered request/client/traffic/security facts in the inspector. Keep navy
#0d1e2d panels, ice #e4f1f8 text, muted #9bb0c1 context, cyan #65d9f1 controls
and amber #f4bd69 warnings, with Segoe UI body text and Bahnschrift headings.
Review: the request is the evidence, so no new dashboard or large header is needed.
An allowed connection must not be presented as verified human browsing or safety.
Web Browsing uses the same compact count/button row as the other User Behavior
filters, immediately after Authentications. Existing timeline action titles carry
allowed/blocked/request outcomes; no extra panel or header is needed.

Apple Private Relay is network context. Add a short lavender #c4bbff label on
navy #0d1e2d beside matched IPs in Connected evidence, timeline rows and the
inspector; retain cyan #65d9f1 actions, ice #e4f1f8 text and amber #f4bd69 threat
warnings. Use existing Segoe UI small labels and Bahnschrift headings. Layout:
IP / Apple iCloud Private Relay badge / custom network name / collapsed blocklists,
left aligned. A stale-copy suffix carries freshness without new prose. Review:
the label must coexist with custom names and threat matches without implying trust
or adding Apple to the five blocklists. Feed health belongs on Connections.
In Connected evidence, put the badge directly beneath the IP, before the record
count. Use the same lavender text and dark violet #25233c badge in IP network
context, with a visible border and wrapping text so narrow cards retain the name.

Per-IP blocklist checks start collapsed in a native details disclosure with a
single summary: IP Blocklists: Matched X/Y. Use Segoe UI 12px, teal for zero
matches with complete coverage, amber for matches or incomplete coverage, and the
existing navy surfaces. Expansion reveals the individual lists and match evidence.
Remove repeated explanatory paragraphs; keep missing/stale coverage as a short
status and keep IPinfo attribution. Review zero, matched, incomplete and private states.

Additional reputation feeds reuse the existing compact source rows and inspector
checklist. Unavailable is amber; it cannot produce Clear. Show source publication
times and preserve the current match colors. Aggregate sources can overlap;
multiple matches do not necessarily represent independent reports.

Navigation caching adds one slim, wrapping row below the search toolbar:
saved evidence time / expiry / Refresh evidence. Use navy #0d1e2d, muted #9bb0c1,
ice #e4f1f8 and cyan #65d9f1, with Segoe UI at 11px. Preserve the compact header
and avoid another status card. Review: explicit timestamps distinguish saved
evidence from a fresh query; keep filtering and event selection on return.

Connected evidence uses amber #f4bd69 text, borders and links on brown-navy
#302719 for IPs matched by downloaded threat lists. Keep Segoe UI labels and
Bahnschrift headings, with the existing navy #0d1e2d, ice #e4f1f8 and cyan
#65d9f1 focus ring. Add a visible Threat-list match label and source tooltip.
Review: the warning must survive selection, hover and expansion into All related
entities. Preserve the distinction between a list match and event severity.

IP reputation should scan as a short checklist: source name on the left, result
on the right. Use navy #0d1e2d, ice #e4f1f8, teal #67d8bc for Clear, coral
#ff9c9c for Matched, amber #f4bd69 for incomplete coverage, and muted #9bb0c1
for not checked. Keep Segoe UI body and Bahnschrift headings. A colored edge and
explicit status carry meaning together. Put IP network context first in the
inspector's Evidence tab and keep each IP's location and reputation grouped.
Add a compact IP Reputation Lists line to the investigation and event summaries.
Review: no new dashboard tiles or change to event severity. Clear means no list
match; stale, unavailable and skipped checks must never read as Clear.

An evidence workbench for IT investigators. The relationship between an account,
its devices and its network activity is the visual signature: a restrained bridge
of connected nodes, with a split timeline and inspector beneath it.

## Tokens

- Deep navy `#081522`: workspace.
- Raised navy `#102436`: working surfaces.
- Ice `#E4F1F8`: primary text.
- Cyan `#65D9F1`: selection and relationships.
- Teal `#67D8BC`: activity and healthy connections.
- Amber `#F4BD69`: detections and demo notice.

Type: Bahnschrift for the wordmark and headings (a technical, condensed Windows
face); Segoe UI for comfortable dense reading. System fallbacks keep assets local.
Body 15px, section titles 20px, page title 32px. All content left aligned, with
tabular numerals for timestamps. Monospace is reserved for raw JSON.

## Layout

The investigation header now prioritizes vertical working space. Keep navy
#081522, raised navy #102436, ice #e4f1f8, cyan #65d9f1 and amber #f4bd69;
use Bahnschrift at 20px for the title and Segoe UI at 11–13px for controls.
Left-align a single desktop toolbar: title and connection status, search field,
lookback and action. Remove the breadcrumb and introductory sentence. Follow with
compact, fully visible warning rows and one horizontal subject/count summary.
On mobile the toolbar wraps, retaining visible labels and 40px controls.

```
 User Investigation   Username/email [____________]   Look back [____] [Investigate]
 Adlumin configured
 [Incomplete evidence: full message, if present]
 alex.morgan / Adlumin records         2668 Events   12 Detections   3 Devices   29 IPs
 [Connected evidence]                 [Activity over time]
```

Review: reduce repeated identity decoration, heading size and padding rather than
hide warnings or shrink evidence text. Keep source provenance and counts readable.
Connections and other pages keep their existing headers.

```
 identity rail | Investigation / connection state
               | username or email              | time range | investigate
               | selected account + evidence counts
               | relationship bridge           | activity over time
               | chronological timeline        | selected event / raw data
```

Mobile: collapse the rail into a header, then stack graph, chart, timeline and
inspector. Preserve keyboard access and keep data horizontally contained.

Review against brief: removed the proposed overview metric-card row. It would
look like a generic operations dashboard and distract from the account search.
Counts sit with the selected account; the bridge is the one expressive element.
No decorative radar sweeps, fake live status, unlabeled risk scores or invented
provider conclusions. Norse influence lives in the angular bridge mark.

## Firewall evidence

Firewall evidence uses the existing navy, ice, cyan, teal and amber tokens and
Bahnschrift/Segoe UI type. Keep the timeline compact: action and application or
signature in the title, then the connection route, zones and rule in the summary.
The inspector keeps left-aligned label/value facts above external IP context so
the original traffic decision is easy to find. No new status cards or risk badges.

```
 Firewall allowed: web-browsing
 source:port → destination:port. TCP. Staff → Internet. Rule: Staff web access
 Inspector: action / route / rule / NAT / session / original record
```

Review: preserve distinct firewall and Adlumin labels when they disagree; never
present a traffic log as an authentication outcome or infer severity from a score.

## Investigation navigation

Large investigations use 100 timeline rows per page. Retain the existing navy
#081522, raised navy #102436, ice #e4f1f8, cyan #65d9f1 and muted blue #9bb0c1;
use Segoe UI at 11–12px for a compact, left-to-right footer. Previous and Next
surround a page count; the existing status states the shown range and total.
Charts, counts and filters use every retrieved record, not just the visible page.
Filtering returns to page one. Raw evidence remains available for each selection.

```
 [100 timeline rows, scrollable]
 [Previous]                 Page 1 of 41                    [Next]
 Showing 1–100 of 4,089 matching events
```

Review: pagination belongs below the timeline, keeping the compact search header
unchanged. Display page navigation separately from incomplete-evidence warnings;
having another UI page is not a missing-data condition.

Keep deep navy #081522, raised navy #102436, ice #e4f1f8, cyan #65d9f1 and
muted blue #9bb0c1. Use Segoe UI for navigation and Bahnschrift for page headings.
The left rail lists User Investigation, Device Investigation, IP Investigation,
Email Investigation and File Investigation, with Connections separated below.
Each opens the shared evidence workbench with a type-specific prompt and subject.
Use a 260px desktop rail so the requested names stay readable. On narrow screens,
place the navigation in a labeled disclosure below the brand rather than squeezing
six links across the header. Mark the active page with aria-current and cyan.

```
 BIFROST                 | Device investigation
 User Investigation      | Hostname                  Look back    Investigate
 Device Investigation    | Connected evidence / timeline / inspector
 IP Investigation        |
 Email Investigation     |
 File Investigation      |
 -----------------------|
 Connections             |
```

Review: keep one workbench with distinct, working entry points rather than five
duplicate pages. No new dashboard cards or provider integrations. Results describe
the entity actually searched; Graph sign-ins remain specific to user investigations.

## Implementation scope

Razor Pages and shared partials; provider-independent event model; demo provider;
Adlumin HttpClient service, raw response normalization and bounded pagination;
Entra or Google Workspace cookie/OIDC authentication with investigator role; CSS and plain JavaScript;
configuration, setup/IIS instructions and focused contract/security tests.
Live telemetry requires authentication even during development. Anonymous preview
is restricted to development, loopback requests, and synthetic data.

## Organization setup

Keep the existing navy #0d1e2d, raised navy #102436, ice #e4f1f8, muted blue
#9bb0c1 and cyan #65d9f1 tokens, Segoe UI body and Bahnschrift headings.
Connections keeps its left-aligned settings and responsive source grid. Label
investigator login separately from data connections; the current provider's status
and the optional Microsoft connection must be clear without opening configuration.
Use the brand subtitle for an optional organization name. No tenant switcher is
needed because each deployment belongs to one organization.

Review: preserve the compact investigation header. Google-only evidence must not
suggest a Microsoft identity. Ambiguous usernames show an explanation in the
existing behavior summary instead of combining counts. Setup copy must distinguish
available Adlumin evidence from direct behavior integrations still to be added.

## SentinelOne timeline

Keep the navy, cyan, teal and amber tokens and the existing left-aligned type
scale. The timeline row carries a descriptive title, provider, record kind and
device; a short status sentence makes an agent snapshot understandable without
opening JSON. Use a hollow marker for snapshots and the existing severity marker
for activity. Amber continues to mean reported detection severity, not an inferred
problem with a device.

```
 All records | Activity | Detections | Device status     Product / feed
 time  ◇  SentinelOne agent status: WORKSTATION       Informational
          Device status / SentinelOne / WORKSTATION
          Agent active. Network connected. 0 active threats reported.
                                      | Agent state, protection, last seen
                                      | Last logged-in user, version, IPs
```

Review: avoid a new health-score card or a generic green "safe" badge. Preserve
every raw record, distinguish recorded status from actions, and make remote-shell
permission and session state separate facts. Activity charts exclude snapshots
and say so. Filters can isolate SentinelOne across Adlumin feeds.

## Microsoft 365 evidence

Exchange send rows reuse the existing navy #0d1e2d, ice #e4f1f8, muted blue
#9bb0c1 and cyan #65d9f1 palette and Segoe UI type. Lead with the operation and
subject, followed by a compact recipient preview. Full recipients and message
metadata use the inspector's existing left-aligned facts; no new cards or controls.
Review: retain the two-line row preview and bounded titles to protect timeline
density. Never relabel an untyped recipient list as To or infer missing CC/BCC.
Keep actor, sending mailbox, operation result and delivery outcome distinct.

MailItemsAccessed uses the same compact subject-first rows and inspector facts.
Keep navy #0d1e2d, ice #e4f1f8, muted blue #9bb0c1, cyan #65d9f1 and Segoe UI.
Rows distinguish Bind from Sync, with a client/folder preview. Number message
entries in the inspector so subjects, folders and IDs retain their associations;
limit previews and explain overflow. Review: access is not proof of a human read,
sync is folder-level activity, and operation counts are not unique-message totals.

Keep the existing palette, type scale and split timeline/inspector. Rows lead with
the actual action and application or file; the second line gives the reported
result and context. The inspector uses the existing labeled facts for sign-in,
device, Conditional Access, actor, target and resource details. Microsoft 365 joins
the existing product filter. Preserve raw JSON as the evidence source.

Review before implementation: no new status cards or inferred safety badges.
Authentication outcome, MFA evidence, policy evaluation and device flags are
separate facts. A directory audit's affected user must not be presented as its
actor. Missing fields stay unknown, and provider detail text remains selectable.
Live review: long sign-in records made the inspector extend far below the timeline.
Keep its desktop height within the viewport and scroll the facts inside the panel;
retain the natural stacked document flow on mobile and keyboard access to the panel.

## IP network context

Use the existing navy surfaces, cyan selections, Segoe UI details and left-aligned
timeline/inspector layout. Add country and network text beneath IP nodes; keep the
IP itself prominent and preserve the node's timeline filtering behavior. Place an
IP network context section immediately after the inspector's IP list, with one
compact definition list per address and visible IPinfo attribution/lookup time.

Use plain text beneath IP nodes and in the inspector for local classifications:
"Internal Address" for the configured Connections ranges and "Private IP address"
for other private space. Reuse the same text in the sign-in modal's network context.
Keep existing navy #081522, ice #e4f1f8, cyan #65d9f1, teal #67d8bc and amber #f4bd69
tokens and Segoe UI type; no new colored badges. Provider facts appear before IP
context. Local labels must not suggest a provider lookup took place.

Review: a map or risk badge would overstate Lite's country/ASN data. Keep current
lookup context separate from historical event evidence. Private/special-use IPs,
missing data and lookup failures need explicit text. Use the existing inspector
scroll behavior and natural mobile flow; no additional dashboard cards.

## Local time display

Keep the existing layout and tabular time typography. Use the browser's local
timezone across timeline rows, chart labels, filters, inspector facts and lookup
times. Show the IANA timezone in section headings and the date-specific zone
abbreviation with times so daylight-saving transitions remain distinguishable.
Review: avoid adding a timezone settings panel for this display preference. Keep
the underlying instants, chronological ordering and original evidence unchanged;
the no-JavaScript fallback remains explicitly labeled UTC.

## Google Workspace evidence

Reuse the navy/cyan timeline, existing type scale, product filter and labeled
inspector facts. Lead with the reported action; distinguish reauthorization from
an initial sign-in. File titles and sharing targets belong beside the action,
while actor, owner and affected resources keep distinct labels. Preserve local
times and the existing IP network context.

Review: avoid interpreting a false suspicious flag as a safety verdict or a
challenge method of none as disabled MFA. Multiple events in one Reports record
stay together, with event-numbered facts instead of one misleading overall result.

## Direct Microsoft Graph sign-ins

Reuse navy surfaces (#0d1e2d), cyan actions (#65d9f1), muted labels (#9bb0c1),
amber notices (#f4bd69), Segoe UI body text and Bahnschrift headings. Place one
“Recent sign-ins” button below the timeline heading. It opens a native dialog
with an independent account and lookback query. The sign-in histogram leads;
a compact outcome strip and paired application/IP lists explain the pattern.
Use teal for success, amber for authorization pending and #f08c99 for unsuccessful
attempts, with text labels for every outcome. All times use the browser timezone.

```
 Recent sign-ins                                      Close
 Entra account                  Look back            Refresh
 Loaded account / exact time window / query status
 Succeeded | Unsuccessful | Pending | Unknown | Outside networks
 [                  stacked time histogram                    ]
 Applications                           Source IPs / networks
 Outcome / outside networks / selected filters / clear
 Time         Application        Outcome          Source IP
```

Review: the user's overview request replaces the earlier inline append behavior.
Use one broad chart, not a row of metric cards. Clicking intervals, applications
or IPs narrows the list below. Counts describe the returned Graph records, with
partial results labeled. Native dialog supplies keyboard focus containment and
Escape dismissal; mobile stacks the breakdowns. No main timeline mutation.

## Sign-in provenance

Keep the existing navy/cyan palette and Segoe UI details. Within the modal show
one row for a sign-in with the same Microsoft event ID and account, with a small
“Microsoft Graph + Adlumin” source line. Place an Evidence source selector above
expandable record details so each provider's facts and original JSON stay readable.

Review: source labels carry evidence, not decoration. Do not merge by timestamp,
IP or correlation ID. Count each Graph sign-in once in the overview, preserve
both originals, and label Adlumin matches as belonging to the current investigation
window. Missing IDs must not hide potentially separate attempts.

## User behavior summary

Replace the time histogram only for User Investigation. Keep navy #0d1e2d,
raised navy #102436, ice #e4f1f8, muted blue #9bb0c1, cyan #65d9f1 and amber
#f4bd69. Segoe UI carries labels; Bahnschrift carries counts. Use a compact,
left-aligned two-column list of recorded actions, with thin row separators and no
individual cards. Each count filters the evidence below; cyan marks selection.

    User behavior                 Loaded evidence
    12 Email sends                3 Sharing actions
     2 File deletions            18 File downloads
     8 File uploads              26 File edits
    Recorded actions / selected time window

Review: this is an evidence summary, not a risk score or baseline comparison.
Count recognized audit records attributed to the searched actor, retain duplicate
evidence while counting native IDs once, and label partial results. Counts follow
other timeline filters but do not collapse when a behavior is selected. Zero means
none observed in loaded evidence, not proof that an action never happened.
Keep the existing time chart for device, IP, email and file investigations.

Put Authentications first in the same compact behavior list, using its existing
Segoe UI labels, Bahnschrift counts, navy #0d1e2d, ice #e4f1f8 and cyan #65d9f1
selection. Eight categories fill four rows without new controls. Review: this is
a filter for recognized authentication evidence, including failures and challenges;
the count must not imply successful logins. Reuse exact actor matching, native-ID
counting and all existing timeline filter composition.

Add Safe Links clicks to the same compact list, using its existing cyan selection,
Segoe UI labels and Bahnschrift counts. Keep the seventh item at normal width;
do not add a filler metric. Its selected rows lead with the reported action and
URL host; full URLs remain selectable text in the inspector. Review: blocks and
warning overrides are different outcomes. Count observed click records, never
mail assessments, URL rewrites, or simulation events; avoid a compromise badge.

All Safe Links clicks uses the existing modal shell beside Recent sign-ins. Keep
the navy, ice, cyan and amber tokens above, Segoe UI labels and Bahnschrift counts.
Use a left-aligned evidence table with most width reserved for the clicked URL:

    All Safe Links clicks                                  Close
    Entra sign-in name       Click lookback          Refresh clicks
    Loaded click actions and counts
    All actions              Only outside our network
    Local time | URL / evidence | Action / threat | Source IP

Review: a separate direct Defender view supplies allowed clicks missing from the
Adlumin audit feed without inflating its behavior counts. Show every returned
action initially, preserve related block/override rows, and label verdicts as
click-time evidence. URLs remain inert text. Reuse the responsive modal and
keyboard behavior; limit table rendering with Show more. Permission failures
must remain distinct from empty history. Do not suggest that an old allowed
verdict establishes current safety.

Click stories stay in that table, replacing the URL-only cell with a short,
left-aligned sentence: actor → clicked URL → email sender → subject. Keep the
existing navy #0d1e2d, ice #e4f1f8, muted #9bb0c1, cyan #65d9f1 and amber #f4bd69;
use the existing Segoe UI body text, with no extra cards or hero. Give the story
column 40% of the table and keep raw details under Click evidence. Review: the
story is a deterministic description of matched evidence, not a generated theory.
Match message ID plus recipient exactly; say when context is missing. Keep full
URLs and subjects in evidence when the narrative preview is shortened.

Custom time ranges use the existing native dark date/time controls, Segoe UI
labels, navy #0d1e2d, ice #e4f1f8, muted #9bb0c1 and cyan #65d9f1. Keep the
compact search row unchanged for presets. Selecting Custom range reveals one
two-column row for Start / End beneath it, stacked on phones. Put the browser
time zone and query limit in one quiet help line. The two Microsoft dialogs use
the same controls and inherit an explicit investigation window. Review: no new
calendar dependency or expanded permanent header; retain native keyboard support
and explicitly distinguish repeated local times at daylight-saving transitions.

## Expected networks

IP reputation stays beside each address in the inspector, with a compact summary
on IP investigations and a source-status table on Connections. Use existing navy
#0d1e2d, raised navy #102436, ice #e4f1f8, muted #9bb0c1, cyan #65d9f1 and amber
#f4bd69, Segoe UI labels and Bahnschrift headings. Layout: IP / list evidence /
source and age / Check AbuseIPDB. The detail dialog shows one IP, report counts,
provider confidence and timestamps in the existing definition-list layout.
Review: no combined threat score or green safe verdict. Show stale and missing
coverage explicitly; distinguish current intelligence from the event's timestamp.
Keep the existing IP-investigation confirmation and raw evidence intact.

Inspector IP pivots use underlined cyan #65d9f1 buttons in the existing evidence
text, with Segoe UI labels and the established focus ring. A compact, left-aligned
dialog uses navy #0d1e2d, ice #e4f1f8, muted #9bb0c1 and border #456a7f. Layout:
title / selected IP / same-window explanation / Cancel + Yes, investigate IP.
Review: keep the address prominent and the current investigation visible behind
the dialog. Cancel and Escape restore focus; confirmation searches in the same
tab using the original evidence window. No extra inspector toolbar or new theme.

The sign-in modal puts an “Only outside our network” switch above the overview.
Reuse navy #0d1e2d, raised navy #102436, ice #e4f1f8, cyan #65d9f1 and amber
#f4bd69, with Segoe UI labels and Bahnschrift headings. Left-align the switch,
scope count and Connections link; stack on mobile. The same switch label appears
above the investigation timeline. Review: expose the existing filter rather than
add another panel of controls. In the modal, the chart, totals and breakdowns must
reflect the switch as well as the list. Missing source IPs stay unknown, and the
switch remains enabled through refreshes until the user turns it off or clears filters.

Reuse navy surfaces (#0d1e2d), cyan actions (#65d9f1), muted labels (#9bb0c1),
amber attention text (#f4bd69), Segoe UI body and Bahnschrift headings. Give
outside-network activity rows an amber text label with the source IP and
a subtle tint; preserve the separate severity badge and cyan selection state.
Place an outside-network filter and a settings link above the timeline controls.
Add a labeled CIDR textarea and Save action at the top of Connections, stacked
on mobile. Show the matched range in the inspector for expected addresses.

Review: color alone is insufficient, and outside-network activity is not a threat
verdict. Check explicit activity source addresses, including directory audit
initiators, Microsoft/Google client IPs and firewall connection sources. Keep
destination, NAT and inventory addresses separate. Missing IPs stay unknown;
private/special-use addresses do not establish an outside origin. Audit records
must not inherit a sign-in label. Retain the compact switch and helper text, with
no new panel or controls. The Graph modal continues to show sign-ins only.
Deduplicated rows retain an outside flag if either source reports one;
source-specific network context remains inspectable. Saved list changes require
a fresh investigation so one timeline never mixes different network baselines.
Named networks replace the Connections textarea with compact, aligned rows:
CIDR range / Network name / Internal or External / Remove. Reuse navy #0d1e2d,
cyan #65d9f1, muted #9bb0c1, Segoe UI controls and Bahnschrift headings.
Show column labels once on desktop and on every stacked row on narrow screens; place Add range beside
Save network ranges. Names appear before provider context in IP details.
Review: distinguish the name from ownership; the most specific CIDR wins,
and External names must retain outside-network highlighting. Use text, not color
alone, for classification. Preserve existing ranges without automatic renaming.
## Evidence locker

Keep the existing navy surfaces, cyan evidence references, amber investigator
notes, Segoe UI text and Bahnschrift headings. Use a compact case header with
Print / PDF and ZIP export beside the title; put settings in a disclosure.

The workbench pairs an ordered narrative on the left with the chronological
evidence timeline on the right. Stable E1/E2 references link findings to records;
event time remains independent of story order. Original JSON, capture provenance
and edit controls stay in disclosures so the story and observed actions dominate.
On narrow screens the two columns stack. A small Save to case dialog works from
the existing inspector and Graph evidence views without replacing investigations.

Review: private/sharing state is explicit, annotation is visually separate from
source content, evidence numbers remain stable, and the print view uses white
paper with local time-zone labels. No dashboard cards or new visual theme.

## Users connected to an investigated IP

Reuse navy #081522 / #0d1e2d, cyan #65d9f1 devices, teal #69d8bd IPs and amber
#f4bd69 reputation warnings. Lavender #c0b4f7 identifies users/accounts. Keep
Segoe UI labels and Bahnschrift headings, with left-aligned node text.

    Users / accounts  →  Investigated IP  ←  Devices
    All related entities: users, devices, other IP addresses

Review: this changes the relationships shown, not the workspace's visual language.
Keep four nodes per side and expand the full set below. Counts and user selection
follow the same record associations and outside-network scope. A recorded account
association does not establish IP ownership; retain the co-occurrence caption.

## Email search and message selection

Keep the investigation palette: navy #081522 and #0d1e2d surfaces, cyan #65d9f1
actions, teal #69d8bd evidence, amber #f4bd69 detections. Keep Segoe UI body text
and Bahnschrift headings. Use a compact, left-aligned message list, with subject
as the link and sender/recipient context beneath it; time and evidence count align
in narrow columns. On mobile the same rows stack without horizontal scrolling.

    Search by [Sender / Recipient / Subject] [Value] [Time range] [Find emails]
    Subject and sender                       Recipients    Latest evidence
    Select message → [Back to emails] → Message context + timeline / inspector

Review: a mailbox-style list serves the analyst's selection task. Reuse existing
timeline controls only after selection. Do not add another dashboard or infer
message identity from subject text. Keep MailItemsAccessed excluded and label
missing identifiers and incomplete evidence explicitly.

## Selected email summary

Retain navy #081522/#0d1e2d, cyan #65d9f1 actions, teal #69d8bd passes,
amber #f4bd69 failures or mixed results, and muted #a2bacb unknowns. Keep Segoe
UI body text and Bahnschrift headings. Replace the long metadata list with a
left-aligned summary: authentication results first, recipients and click accounts
below, with identifiers in a disclosure. Stack the two evidence lists on mobile.

    Back to emails / Subject / From
    SPF [result]   DKIM [result]   DMARC [result]
    Recipients + delivery status | Clicking account / URL / action / local time
    [Message identifiers]       [Summary coverage / refresh]

Review: these are message-specific evidence lists, not generic metric cards.
Keep counts secondary to names. Never label an unconfirmed recipient delivered,
a blocked click opened, or a missing authentication result passed. Load Graph
details asynchronously so the existing timeline remains usable, and preserve the
cached summary when navigating back to the same message.

## Email connected evidence

Reuse navy #081522/#0d1e2d surfaces, cyan #65d9f1 message relationships,
teal #69d8bd reported delivery, amber #f4bd69 blocked or mixed evidence,
and muted #a2bacb unknowns. Keep Segoe UI body and Bahnschrift headings.
Replace the email's device/IP diagram and duplicate summary lists with one
left-aligned, three-column people view beneath the authentication results:

    Connected evidence / People associated with this message
    Reported senders       Recipients             Accounts clicking links
    address               address + delivery     account + actions / count
                                                 expand for URLs and times

Stack these roles on mobile; scroll long lists within each role. Native
disclosures keep click details available without adding a modal. Repeated
addresses merge within a role, but an account may legitimately have several roles.

Review: independent role columns avoid implying that every recipient received
the message or every clicking account was an original recipient. Sender addresses
are reported metadata, not verified authors. The view belongs to the message
summary and refreshes with it; timeline filters below do not alter its scope.
This replaces the old email graph rather than adding another duplicate panel.

## Sign-in attempts with multiple original logs

Retain navy #081522/#0d1e2d, cyan #65d9f1 selection, teal #69d8bd activity,
amber #f4bd69 warnings, Segoe UI text and Bahnschrift headings. Keep one timeline
row per exactly matched native attempt and account, with a small original-log
count in the existing metadata line. Reuse the inspector's source selector:

    Sign-in attempt / 2 original logs → Original log [Entra sign-in / audit]
                                       Evidence | Raw record

Review: source choices must distinguish two records from the same Adlumin feed.
Changing the selection changes the details and original JSON together. Preserve
each record's own outcome, and keep Save to case attached to every original.
No new panels or layout changes; native controls retain mobile and keyboard use.

## Email investigation from an inspected event

Keep navy #081522/#0d1e2d, cyan #65d9f1, muted #8aa3b6 and text #e6f0f6;
reuse Segoe UI body text and Bahnschrift headings. Place a labeled secondary
action beside Save to case, left aligned and wrapping on narrow screens:

    Event title and summary
    [Save to case] [Investigate email]
    Evidence | Raw record

The action opens the existing compact dialog treatment with a native selector:
subject, sender, or recipient from the selected original record. Preserve the
investigation's exact time window and open the email results list. Hide the
action when the record supplies no usable email search metadata.

Review: a title link would conceal navigation behind evidence text; an explicit
action belongs beside Save to case and preserves the compact inspector. The
dialog resolves multiple possible addresses without guessing that the actor is
the sender. Reuse existing colors, focus treatment and modal spacing; no new
decorative elements or always-visible metadata panel.

## Common log enrichment

Direct email navigation reuses the existing cyan secondary inspector action,
navy panels, Segoe UI text and selected-message view. A message ID opens that
message immediately from loaded evidence; its existing summary lookup adds
recipients, clicks and authentication. The search dialog remains for events
without a usable ID. Ambiguous IDs show the matching messages for selection.
Review: no additional panels or confirmation step; retain the exact time window
and make the loading state explicit on the clicked action.

Retain the existing navy #081522/#0d1e2d, cyan #65d9f1, teal #69d8bd,
amber #f4bd69 and text #e6f0f6, with Segoe UI body text and Bahnschrift headings.
Use the current left-aligned timeline and inspector: readable native action/title,
one concise summary, then labeled evidence facts and the original record tab.

    Timeline: action / file or risk / actor and application context
    Inspector: provider facts / detection provenance / original JSON

Review: the missing information is in provider fields, not layout. Reuse the
existing facts table and local-time rendering, avoid more panels or header height,
and keep risk assessments, detection metadata and actual activity outcomes distinct.
Check the dense risk/file details in the existing inspector at desktop and mobile.
