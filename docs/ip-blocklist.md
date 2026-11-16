# Managed IP blocklist

Investigators manage the organization's list from **IP blocklist** in the sidebar.
Paste one IPv4 or IPv6 address per line and select **Add to blocklist**. Invalid
batches are rejected together. Equivalent IPv6 and IPv4-mapped forms are
normalized, duplicates are combined, and existing entries are preserved.
This version accepts individual addresses, including deliberately selected
private addresses; it does not accept CIDRs, ranges, URLs or inline comments.
The Bifrost list holds up to 10,000 addresses. Check the capacity of your firewall
before using a large list.

An IP investigation includes **Add to blocklist** beside its reputation context.
Expand it and confirm the exact address. The action returns to the same saved
investigation and shows **On your IP blocklist**. It also works when no Adlumin
logs match the investigated address. The management page provides filtering,
paging, confirmed removal and a `.txt` download.

Optional private notes can be added with an address and edited later. A batch note
applies only to newly added addresses; existing notes are preserved. Notes are
visible to signed-in investigators inside Bifrost. The public feed, text download,
and IP reputation results never include them.

Every investigation checks the **Bifrost IP blocklist** alongside the external
reputation sources. Matches use the same amber highlighting and list-name display.
Private and special-use addresses are checked against this managed list only.
Reopening a cached investigation uses the latest managed list without another
Adlumin query. Adding an address does not automatically add other matching IPs.

## Palo Alto EDL

The open, read-only endpoint is:

```text
https://<bifrost-hostname>/feeds/blocklist.txt
```

It returns `text/plain; charset=utf-8`, with one canonical address per line and no
HTML, comments, passwords or Entra redirects. Anyone with network access to that
URL can read it. All management routes still require the investigator role and
form antiforgery protection. Demo mode cannot edit or publish the real list.

In **Objects → External Dynamic Lists**, create an **IP List** with that Source
URL. Leave **Client Authentication** disabled, select a certificate profile that
trusts Bifrost's HTTPS certificate, and choose a retrieval interval. Reference the
EDL as the appropriate source/destination address in your block rule. The
firewall's management/service-route interface must be able to resolve and reach
the hostname. Use **Test Source URL**, retrieve the list, and verify **List Entries**.
See Palo Alto's [EDL settings](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists).

Publishing an IP is not confirmation of firewall enforcement. Changes take effect
after the firewall successfully retrieves and applies them. An empty Bifrost
list produces an empty response; Bifrost does not insert a fake address.
Palo Alto can retain an old copy when the retrieved file is empty, so confirm or
clear the previous EDL entries/policy on the firewall when removing the final
address. Bifrost displays this warning on the empty list and final-removal form.
See Palo Alto's [empty-feed behavior](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000boJmCAI&lang=en_US).

## Storage and deployment

Production stores the source file at
`<Storage:DataDirectory>\blocklists\managed-ip-blocklist.json`, separate from releases.
Development without an explicit storage directory uses
`%LOCALAPPDATA%\Bifrost\blocklists\managed-ip-blocklist.json` to keep it outside OneDrive
and the checkout. Include this directory in server backups and migrate it
separately when moving from development to IIS. `write.lock` coordinates changes
between IIS worker processes. This private JSON file holds addresses and notes
together; the public text feed is generated from addresses only.

Updates use a temporary file and atomic replacement. Concurrent additions merge
under a lock; stale removal and note-edit forms are rejected. Removing an address
also removes its note. A malformed or unreadable source
file produces HTTP 503, rather than silently publishing an empty successful feed.
Manage the file through Bifrost; if performing a manual restore, stop the app
first. Local files and blocklist data are excluded from source control and
deployment packages. Firewall behavior must be verified on the destination
PAN-OS version; no firewall rule is changed by Bifrost itself.
