# Customizing views

Select **Customize view** above the page to edit your layout. On investigation
dashboards, drag a panel's grip to the upper or lower part of another panel to
place it before or after that panel. Drag the lower-right corner to change its
width and height. Widths snap to the dashboard grid; content scrolls inside a
panel when it needs more room. Panels never overlap.

The User Investigation dashboard supports Connected evidence, User behavior,
Sign-in logs, Investigation timeline and Event inspector. Other entity investigations
support their connected evidence, activity, timeline and inspector panels where present.
Search controls, the investigation summary and coverage warnings stay above the dashboard.

Sign-in logs keep their dense table at full width. Reducing the panel's width switches
to compact, clickable records with application, result, time, account, IP, location,
client, device and error code. Sorting and pagination stay in sync between both views;
select a record to jump to its investigation timeline entry. Returning the panel to
full width restores the table. Both views use the same loaded Adlumin evidence.

While customization is active, expand or collapse any panel or native disclosure
to choose its default state, including nested sections and dynamically loaded evidence.
These preferences also work on other Bifrost pages. Outside customization mode,
collapse controls are temporary: opening evidence through a link or a validation
error does not change the saved defaults.

Changes save automatically. Wait for **View saved for your account**, then select
**Done**. A failed save remains visibly unsaved and offers **Retry**. **Reset to default**
restores the current page's original order, widths, natural heights and collapsed states;
it does not change other users or other pages. Sign-in logs return to collapsed.

Keyboard controls are available when customizing:

- Focus a move grip and use arrow keys to move a panel earlier or later.
- Focus a resize corner and use left/right to change width, up/down to change height.
- Home on a resize corner restores its natural height. Escape cancels an active drag.

Narrow windows stack panels in their chosen order while retaining desktop widths.
Collapsed panels take only their heading's height and restore their chosen size when
expanded. Printing includes evidence without the editing controls or scroll-height limits.

Preferences are stored in `user-views` beneath `Storage:DataDirectory` on servers.
Development uses the local Bifrost application-data directory when no storage directory
is configured. Include this folder in normal server-data backups. No new permissions,
database or provider connection is required. Files contain panel dimensions and
structural section keys, not evidence contents. Identity and view filenames are hashed;
the authenticated subject, tenant and issuer determine ownership. There is no user-ID
parameter for reading another investigator's preferences. Writes require antiforgery
validation and are atomically replaced. The most recent save for a view wins across
browsers. Local demo mode uses one demo profile.

Verification: backend checks cover persistence, ownership, scope isolation, input
validation and protected routes. The browser fixture covers dragging, resizing,
keyboard operation, native disclosures, reset, responsive stacking and save failure.
Run `node tests/collapsible-sections.browser-server.cjs` and open
`http://127.0.0.1:5194/layout` to run the interaction checks; use `/` in a fresh
server run for the existing collapse checks.
