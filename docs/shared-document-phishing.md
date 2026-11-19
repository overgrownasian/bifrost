# Shared-document phishing investigation

## Workflow

Open **Shared-document phishing** in the sidebar. Keep this page open while its
searches open in separate tabs. Enter what is known, work through the evidence,
then return with newly discovered indicators. The workflow never visits a
submitted link.

1. Find the sharing notification by recipient, sender address, sender display name,
   subject or message ID. Display names and subjects match the complete text, ignoring capitalization;
   compare the returned addresses because names can be impersonated.
   Keep the mail sender, document owner and reported sharing actor separate.
2. Paste a Google document URL or ID. Search file history for reported sharing
   and access, then search web activity by the same case-sensitive document ID.
   The URL search itself uses Bifrost's existing case-insensitive contains match;
   verify the exact ID in each original URL.
3. Search the suspected destination URL/domain across users. If it is unknown,
   inspect the reported account's web browsing near the document access time,
   then return and enter the destination. Inspect referrers and redirect chains
   where reported; proximity alone does not prove a navigation chain.
4. Review each exposed account's sign-ins, OAuth activity and subsequent actions.
   A destination request does not establish password entry or account compromise.
5. Save selected originals to one Evidence locker case. Record conclusions and
   gaps separately for notification, document access, destination activity and
   account activity. Export from the case when ready.

The time range starts as a fixed 24-hour interval ending when this page opens.
All search actions post the same UTC bounds through the existing investigation
route, authentication, antiforgery validation and source connections. Edit the
range explicitly to widen or narrow it; the maximum remains seven days.
Indicators remain in the open form, not local/session storage. This is a search
guide, not a saved case or an automatic assessment of exposure.

## Evidence coverage

- Existing Google evidence comes from Adlumin. This workflow adds no direct
  Google Reports connector or document-content permissions.
- External ownership can limit Drive audit visibility. No returned event is not
  proof that the document was never opened. Current file permissions are a
  snapshot, not historical recipients.
- Drive's URL Accessed event describes Apps Script activity, not a user's click
  inside a document. Use available iboss/browser/endpoint records for that hop.
- Safe Links may document the notification link; it does not guarantee coverage
  of the subsequent link inside Google Docs.
- A request, a blocked attempt, a successful page load and a confirmed compromise
  are distinct findings. Review source warnings and preserve unknowns.

References: [Google Drive log coverage](https://knowledge.workspace.google.com/admin/reports/drive-log-events),
[Microsoft Safe Links click schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table).

## Design

Reuse navy #081522, panel #102436, ice #e4f1f8, muted #9bb0c1,
cyan #65d9f1 and amber #f4bd69. Keep Bahnschrift headings and Segoe UI body text.
Use a left-aligned, numbered investigation sequence; numbers encode the actual
workflow, with questions and search actions alongside their evidence limits.

    Shared-document phishing
    Known account / fixed time window
    1  Who received the notification?    email search
    2  Who accessed the document?       file + web searches
    3  Who requested the destination?   URL search / discover URL
    4  What happened to the account?    user search
    5  What can the evidence support?   one Evidence locker case

Review: preserve the existing workbench palette and typography. Use one continuous
sequence with dividing lines instead of five dashboard tiles. Keep coverage
guidance next to the action it affects, with no automated compromise verdicts.
