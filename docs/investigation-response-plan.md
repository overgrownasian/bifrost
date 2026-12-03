# Investigation response and remediation

## Purpose

Extend Identity Response's workflow to the other investigation types. Evidence establishes candidate targets; current provider reads establish what can actually be changed. No production remediation is performed during implementation or verification.

## Delivery plan

1. Reuse the Remediator policy, encrypted configuration, SQLite audit storage, investigation ownership checks and movable dashboard widgets. Add resource-specific prepared plans alongside existing identity plans so identity behavior stays intact.
2. Build file response first: current provider metadata and direct permissions; change read/write access, remove selected access, revoke sharing links, transfer eligible Google My Drive ownership, and trash/recycle a file. Require a selected file and verified stable provider IDs. Never modify folders or inferred filename matches. Keep inherited permissions, shared-drive ownership and unsupported Microsoft ownership changes unavailable with an explanation.
3. Add email response for a selected message: resolve exact Internet Message-ID matches in explicitly selected, verified organization mailboxes. Move selected copies to trash, junk or inbox. Report each mailbox independently; no subject-based deletion, permanent purge, silent tenant-wide search or claim of total eradication.
4. Add network response: audited add/remove operations against the managed IP EDL and a URL EDL. URL searches are substring searches, so require selection of a concrete observed destination and explicit blocking scope. Verify local list state and distinguish that from downstream firewall enforcement.
5. Add endpoint response for the selected endpoint platform: current inventory lookup, explicit immutable-ID selection when ambiguous, isolate and restore connectivity. Track asynchronous acceptance separately from provider-confirmed completion. Add connection controls and permissions guidance in Settings.
6. Add a shared resource-response panel to Device, IP, URL, Email and File investigations. Phishing workflows lead to the corresponding exact file/message/destination response. Use progressive disclosure for configuration, target identifiers and errors.
7. Test role/CSRF enforcement, evidence ownership, exact target binding, protected resources, stale/expired plans, duplicate execution, provider failures, uncertain outcomes, partial batches, audit integrity and UI rendering. Review the desktop and compact layouts. Restart the development server for preview.

## Workflow and guarantees

- Global remediation enablement and Bifrost.Remediator remain required. New remote provider writes are separately configurable and initially disabled.
- Read current status → choose action and operations → enter reason/case → server prepares an expiring plan → review exact targets/impact → explicitly confirm → execute once → verify each result → audit history.
- Execute accepts a stored plan ID, not client-supplied provider IDs, URLs or arbitrary request bodies. Plans belong to their preparing investigator. Re-read relevant state before mutations; changed identity or permissions requires a new review.
- Operations are independently recorded as queued, running, request accepted, verification pending, verified successful, failed or skipped. A timeout is never represented as confirmed failure or success. No mutation retries or automatic rollback of successful containment.
- Credentials remain server-side. No passwords, tokens, message bodies or document contents enter response plans/audits. Preserve evidence already saved to cases.
- File deletion uses the provider's recycle/trash mechanism. Ownership transfer is provider-specific and requires a verified internal destination; mandatory provider notifications are disclosed in the review.
- External API scopes and product capabilities are explicit setup requirements, not permissions Bifrost grants itself. Provider-specific unsupported operations are omitted or explained.

## Visual direction

Retain Bifrost's existing palette: navy #081824, panel #0c2130, text #d5edf7, muted #99b7cc, cyan #61d5ef and amber #ffbf57; restrained red only for destructive impact. Segoe UI body text and existing Bahnschrift headings. Compact, left-aligned target summary; provider status; two-column action cards; expandable technical details; independent operation progress; resource-wide history with filters. Stack on small screens. Reuse response state styling and keyboard-accessible dialogs; avoid new navigation chrome or decorative dashboards.

```text
Response & Remediation                         refresh / collapse
Verified target / provider / state / checked time
Current permissions or candidate endpoints/mailbox copies
[Contain / remove access]    [Restore / change access]
[Trash / transfer owner]    [Other supported action]
Operation results: one row per selected operation
History: action, analyst, reason, case, target, outcome, local time
```

The layout is intentionally based on the existing Identity Response panel. Resource-specific target selection replaces the identity account picker; provider capabilities determine the action cards.

## External constraints

Google My Drive ownership can transfer between eligible Workspace users in the same organization; shared-drive content has organizational ownership. Microsoft Graph file permissions do not provide a general equivalent to transferring a SharePoint/OneDrive owner. Mailbox trash/junk moves are not Purview/Defender quarantine or permanent purge. A managed EDL update is not proof that a downstream firewall has fetched or enforced it.

References: [Google ownership](https://developers.google.com/workspace/drive/api/guides/transfer-file), [Microsoft file permission removal](https://learn.microsoft.com/en-us/graph/api/permission-delete), [Microsoft mailbox moves](https://learn.microsoft.com/en-us/graph/api/message-move), [Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes), [Defender isolation](https://learn.microsoft.com/en-us/defender-endpoint/isolate-machine).
