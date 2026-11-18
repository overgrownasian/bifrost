# Evidence locker

The locker stores selected investigation records in durable cases. It is separate
from the 30-minute investigation navigation cache and survives application restarts.
Source connections remain read-only; case changes are local to Bifrost.

## Investigator workflow

1. Open an investigation and check the events to preserve in its timeline. Use
   **Select this page** for the visible page, then **Add to case**. Selections persist
   while paging and filtering; the count identifies selections not on the current
   page. **Clear selection** clears the whole selection. For a single event,
   **Save to case** remains available in its inspector and expanded Graph evidence.
   Choose an existing open case or create a private case in the dialog.
2. Add an optional investigator note and save. A merged sign-in saves all its
   underlying source records. An exact repeated original from the same source is
   kept once within a case; saving it again does not overwrite its note. A batch
   supports up to 100 original source records, including all originals behind merged
   events. The optional note applies to each new record. Saves are atomic: an
   unavailable original or a capacity error adds none of the batch. Selection resets
   when leaving or refreshing the investigation; saved case evidence remains durable.
3. Open **Evidence locker** in the sidebar. The case's **Evidence timeline** shows
   saved records oldest first, using local times with time-zone labels. Records
   without a reported event time appear last. E1, E2, etc. are stable references
   assigned when records are saved, so their numbers need not be chronological.
4. Use **The story** to write findings and link supporting evidence. Arrange story
   sections with Move up/down; this does not change event timestamps. Save edits
   before using the ordering controls. Investigator notes and interpretations are
   displayed separately from the original records.
5. Use **Print / PDF** for the narrative and included timeline, then the browser's
   **Print / Save as PDF**. Use **Export evidence ZIP** for the complete retained
   case, including excluded records, JSON originals, capture snapshots, CSV,
   annotations, story, history and a SHA-256 file manifest.

An excluded record remains in the locker and ZIP. Remove its story references
before excluding it from the printable report. Closing a case prevents further
evidence, annotation and story edits; the owner can reopen it in Case settings.
There is no permanent deletion or file-upload action in this version.

## Access and integrity

Cases are private to their creator by default. **Share with all investigators in
this deployment** grants other authenticated investigators read/export access and
permission to add evidence and edit notes/story. Only the owner can rename, change
the summary, share/unshare or close/reopen a case. Sharing is deployment-wide, not
a per-person invitation. Each deployment belongs to one organization.

Owner identity includes the authentication provider, issuer, tenant and stable
account identifier. Signing in through a different provider does not automatically
give access to that account's private cases. Preserve the authentication identity
configuration when moving a deployment; review ownership migration separately if
changing tenants/providers. All case routes, originals and exports enforce access.

Capture requests contain only server-issued investigation and event references.
The server retrieves the original from the investigator's cached result; it does
not accept replacement evidence JSON from the browser. Expired or evicted results
must be refreshed before saving. Demo records cannot be captured.

Each immutable snapshot includes the normalized event, original JSON, search
window, source/origin, load and save times, saving investigator, and the loaded
enrichment and coverage warnings. The JSON is the parsed provider record held in
Bifrost's server cache, not the original HTTP response bytes: serialization can
normalize whitespace. Its SHA-256 covers the exact UTF-8 bytes saved and exported.
The snapshot has a separate SHA-256. Viewing/exporting verifies both hashes and
does not refresh IP enrichment or issue new provider queries.

SQLite triggers prevent ordinary updates/deletes of captured originals and audit
entries. Case edits use a version check to reject stale concurrent changes. History
records saves, note changes, settings, story changes and export requests. Displaying
Original JSON uses the same audited original-download endpoint. The case shows the
latest 50 history entries; the ZIP contains the full history.

These controls detect accidental changes and separate observations from analysis.
They are not WORM storage, a trusted timestamp, source authentication, or a complete
chain-of-custody system. An administrator with database access can bypass them.
Protect the disk and backups with OS permissions and volume encryption.

## Storage and backups

| Environment | Database path |
| --- | --- |
| Development, no explicit data directory | `%LOCALAPPDATA%\Bifrost\evidence-locker\locker.db` |
| Explicit `Storage:DataDirectory`, including IIS | `<Storage:DataDirectory>\evidence-locker\locker.db` |

The development default deliberately keeps the database outside the repository
and OneDrive. Existing feed/network settings still use development `App_Data`.
IIS requires a permanent local data directory separate from application releases.
See [IIS deployment](iis-deployment.md). Do not put the database on a sync folder,
network share or inside a Git checkout. The current design targets one app server.

Backups are **not scheduled automatically**. For a consistent manual backup:

1. Stop the development process or dedicated IIS application pool and wait for
   it to exit.
2. Copy the entire `evidence-locker` directory to protected backup storage. Include
   the deployment's settings and identity configuration in your recovery plan,
   with credentials protected separately. Keep an off-server copy.
3. Restart the app and verify a case. Test restoration into an isolated location
   before relying on the backup.

For live backup tooling, use the [SQLite backup API](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/backup),
not a direct copy of a database being written. Restoring an older database replaces
later evidence and requires an explicit recovery decision. Application deployment
and rollback never copy, delete or restore the data directory.

The initial schema version is 1. A database with a newer schema is rejected rather
than rewritten. Take a verified backup before future schema migrations and check
compatibility before rolling application code back.

## Current limits and export conventions

- Up to 1,000 records and 64 MiB of snapshot data per case; 2 MiB per record. A
  multi-record capture is atomic: exceeding a limit rejects the whole batch.
- Up to 100 story sections, with 100 evidence references per section; headings
  are 160 characters, notes/summary/section text 8,000 characters.
- Exports are generated in memory. The limits target focused cases, not an archive
  of every event in an investigation. Storage capacity and backup retention need
  operational monitoring; there is no automated case retention or purge.
- CSV timestamps use UTC. Browser and printable views use the viewer's local time
  zone. CSV text is quoted and spreadsheet formula prefixes are neutralized.
- Hashes in `manifest.json` cover all other ZIP files. Original/snapshot hashes
  also appear in `case.json`. The manifest is not digitally signed.
