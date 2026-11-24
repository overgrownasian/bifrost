# Phishing Investigation

Email lists and phishing records show **Blocked at delivery** when loaded provider
evidence explicitly reports a delivery block. The email list combines evidence by
message ID: **Mixed delivery: includes blocked** means both blocked and delivered
outcomes were recorded, potentially for different recipients or times. Quarantine
and release observations have their own labels. These describe recorded outcomes,
not a guarantee about every recipient or the message's current location.

Tags use existing evidence and require no additional provider lookups. A phishing
verdict, blocked URL click, failed delivery, or later removal from an inbox does not
establish blocked delivery. Unknown outcomes remain untagged. Field mappings follow
[Microsoft delivery actions](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)
and [Google Gmail event types](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/gmail).

`/investigate/phishing` is the phishing reports and detections workbench. Select up to
seven days, load records, then filter Microsoft/Google and User reports/Provider
detections/Other records. Filters and pagination use the investigator's private
30-minute evidence cache. Refresh retrieves evidence again. Each result preserves
its source, timestamp, original JSON, reason and provider verdict separately.

Microsoft user reports are `UserSubmission` mail records in Adlumin with an explicit
phishing report reason in `SubmissionReason`, `ReportedReason` or `ReportType`, including
named `ExtendedProperties`. A numeric `SubmissionType` or a provider rescan verdict
alone does not establish that the user reported phishing. Missing reasons, spam,
not-spam, non-mail submissions and `AttackSimUserSubmission` training reports are
excluded. An explicit phishing report remains visible when Microsoft later returns
`NotSpam`; the user's report and provider verdict are separate evidence.
Custom organization mailbox submissions also require an explicit phishing report reason.
Triage and administrator submission records need a phishing reason or, when the reason
is absent, a phishing provider verdict. These records remain Other records rather than
additional user reports; an explicit non-phishing reason excludes the submission.

Microsoft detections include structured phishing verdicts in `TIMailData` and
Microsoft Graph `EmailEvents`, plus phishing Defender alerts in Adlumin. An alert
about a user report is Other records, not a second user submission. Graph uses the
existing ThreatHunting.Read.All connection, a maximum seven-day window within 30 days,
and a 2,000-record limit with a visible warning. Counts measure records rather than
unique messages: delivery, report, review, and alert evidence can concern the same email.

Google supports Alert Center User reported phishing records, phishing reclassifications
and potential employee spoofing detections. A generic Suspicious message reported alert
alone does not establish a phishing report. Gmail
audit report/classification events are included when an explicit phishing classification
is present. An explicit non-phishing classification takes precedence over a phishing
classification reason. A generic spam flag or a subject containing "phishing" is insufficient.
Google message details are shown when present, with the full alert preserved for
multi-message evidence. Google evidence must be ingested into Adlumin's Google Workspace
feed; this feature does not configure a direct Google API connection or ingestion.

Adlumin candidate searches use cloud integration endpoints, retain only recognized
Microsoft/Google phishing records, and share the existing pagination, 90-second,
5,000-record and 32-MiB limits. Every partial-query warning remains visible. Zero
results does not establish the absence of phishing or complete ingestion.

Investigate email uses the exact message ID when available, or a labeled subject/address
search otherwise. Reported and clicked email links each have an Investigate action
that opens a Bifrost URL search with the exact URL and existing time window; it never
visits that URL. Unsupported, absent or oversized URLs have a disabled action.

Schema references:

- [Microsoft submission audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#submission-schema)
- [Microsoft EmailEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)
- [Google phishing alert payload](https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/MailPhishing)
- [Google Gmail audit events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/gmail)
