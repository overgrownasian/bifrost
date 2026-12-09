# Email investigation

Search by sender, recipient, sender domain, recipient domain or either domain. Domain searches are case-insensitive exact domain matches: `example.org` (or `@example.org`) matches addresses at that domain, not `sub.example.org` or `notexample.org`. Both Adlumin and Defender results are checked against the selected field. Existing time bounds and partial-result notices still apply.

Select an email to use:

- **View headers:** recorded headers when present, or an on-demand lookup of an exact mailbox copy. Choose a recorded recipient and Microsoft 365 or Google Gmail. **Raw Headers** preserves the returned text; **Parsed Headers** shows message fields, oldest-first delivery hops and delays, reported authentication results, spam/filtering diagnostics and all header fields. Duplicate fields remain separate. Encoded display names and subjects are decoded when supported. Unknown timestamps and clock skew remain explicit. Provider metadata can normalize original line folding; this is not a byte-for-byte MIME export.
- **Copy headers:** copies raw text from Raw Headers. From Parsed Headers it copies bordered HTML tables and a tab-separated plain-text fallback, including the mailbox/source. Rich-text ticket editors can retain the tables; editors that strip HTML receive text. The built-in analysis runs locally in the browser, with no external analyzer navigation or upload. Authentication values are reported claims from headers, not new cryptographic verification. Diagnostic field reference: [Microsoft anti-spam headers](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo).
- **View email:** **Text email** and **HTML email** tabs for the selected mailbox copy. Text includes available envelope fields. HTML preserves supported inline formatting and tables in a separate sandboxed renderer; images, scripts, forms, embedded content and link navigation are removed. Stylesheets, unsupported CSS and attachments are excluded, so layout can differ from a mail client. A copy without HTML shows an explicit unavailable state. Reads do not mark mail as read. Encrypted, deleted or quarantined messages may not have an accessible mailbox copy.
- **Mailflow & diagnostics:** dated delivery observations from collected evidence. This does not equate sending, release from quarantine or a click with confirmed delivery or reading.
- **Exchange Online message trace:** current provider trace results for the exact Internet Message-ID and original investigation window. Expand each recipient for processing events, actions, reasons and raw provider diagnostic text. Trace results are cached with the owner-scoped investigation; Refresh queries again.

Mailbox reads require one Internet Message-ID and a recipient from the saved message or summary. They never search by subject, accept an arbitrary mailbox from the browser, mutate mail, or require the Remediator role. The endpoints require investigator authentication, ownership of the saved investigation and CSRF protection. Responses are `no-store`; message bodies remain in the open modal rather than being saved to the database or evidence cache. The HTML frame has an opaque sandbox origin and its own restrictive content policy; only Bifrost's renderer script runs there. The main application's content policy is unchanged.

## Mailbox access

Microsoft uses Settings → Data connections → Microsoft Graph. Header metadata can use application permission `Mail.ReadBasic.All`; body previews need `Mail.Read`. Existing `Mail.ReadWrite` also covers these reads. Grant admin consent and scope mailbox access according to the organization's Exchange application access policy/RBAC configuration. No delegated `User.Read` change is needed. See [get message](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0).

Google uses the existing service-account key and allowed Workspace domains under Settings → Response & remediation → Google Workspace. Enable Gmail API and domain-wide delegation for `https://www.googleapis.com/auth/gmail.readonly`. When Gmail response is enabled, Bifrost reuses its existing `https://www.googleapis.com/auth/gmail.modify` authorization instead. Directory and Drive scopes alone do not grant Gmail access. See [Gmail message lookup](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/list) and [get message](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/get).

## Exchange Online trace setup

Uses the existing Graph connection; no Exchange PowerShell runtime or extra Bifrost credential is required.

1. Grant **Microsoft Graph → Application → ExchangeMessageTrace.Read.All** to that app and grant tenant admin consent.
2. Provision Microsoft's message-trace service principal once in the tenant. An administrator can use Graph PowerShell:

   ```powershell
   Connect-MgGraph -Scopes 'Application.ReadWrite.All'
   $traceApplication = '8bd644d1-64a1-4d4b-ae52-2e0cbf64e373'
   if (-not (Get-MgServicePrincipal -Filter "appId eq '$traceApplication'")) {
       New-MgServicePrincipal -AppId $traceApplication
   }
   Disconnect-MgGraph
   ```

   `Application.ReadWrite.All` is for this administrator setup session, not Bifrost's runtime app. Provisioning can take several hours.
3. Enable **Settings → Data connections → Exchange Online message trace**, save, and restart Bifrost when prompted.
4. Select an email and choose **Load message trace**.

The Graph trace API supports the global Microsoft cloud, up to 90 days of history, ten days per query, and 100 requests per five minutes for trace and detail endpoints separately. Bifrost retains its existing investigation time-range limit, caps a trace at 5,000 recipients, loads recipient details only on expansion and does not automatically retry throttled requests. Partial traces remain labeled. Setup and limits: [Microsoft onboarding guide](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/graph-api-message-trace), [trace API](https://learn.microsoft.com/en-us/graph/api/messagetracingroot-list-messagetraces?view=graph-rest-1.0), [recipient details](https://learn.microsoft.com/en-us/graph/api/exchangemessagetrace-getdetailsbyrecipient?view=graph-rest-1.0).

Mailbox lookup caps at ten exact copies, headers at 256 KB per copy, body preview at 1 MB of text and provider responses at 4 MB. Larger or malformed messages report an error rather than silently presenting truncated evidence. These features add no third-party package dependencies.
