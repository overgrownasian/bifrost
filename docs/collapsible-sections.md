# Collapsible panels and sections

## Design

Keep Bifrost's navy #081522, raised navy #102436, ice #e4f1f8,
muted #9bb0c1, cyan #65d9f1 and amber #f4bd69, with its existing Bahnschrift
headings and Segoe UI text. Add an arrow-only button beside each section title:
down to collapse, up to expand. Keep action labels available to screen readers.
Keep titles, counters and header actions visible; collapse the
section's contents independently of its parent.

    Panel title                         ∨
      Section title                     ∨
        Existing content and controls
      Another section                   ∧

Review: retain existing panel boundaries and visual hierarchy. Sections start
expanded and native details keep their original defaults unless the investigator
saves a different default through [Customize view](customizing-views.md).

## Scope and behavior

The shared enhancement covers titled panels, sections and articles throughout
investigations, Connections, the shared-document workflow, Evidence locker,
blocklist, and dialog results. Explicitly marked containers can opt in too.
Page navigation, modal Close buttons and notices outside sections stay available.
The main investigation search and investigation summary remain expanded without controls.

- Collapse changes visibility only; form values, source visibility, event
  handlers, loaded records and requests remain intact.
- Native buttons expose expanded state and the title to assistive technology.
- Sections loaded later receive the same controls. Stable section IDs retain
  their state when an asynchronous fragment replaces them on the same page.
- No evidence or section titles are written to browser storage. A page reload
  restores the investigator's saved defaults from the server. Ordinary collapse
  clicks remain temporary; only clicks during Customize view update the defaults.
- Invalid form controls and links to a section reveal their collapsed ancestors.
  Selecting a timeline event reveals its inspector.
- Collapse hiding applies only on screen. Printed reports include every section
  regardless of its on-screen collapse state; provider-hidden content stays hidden.

The enhancement preserves body elements in place, so existing ID-based queries,
forms and layout selectors keep working. Add a heading to a new section to make
it collapsible; use `data-no-collapse` for a container that must remain visible.

## Verification

Run `node tests/collapsible-sections.browser-server.cjs`, then open its printed localhost
URL in a browser. The fixture exercises nested controls, dynamic updates, input
preservation, validation, focus, hash links and screen-only hiding. It posts results
back to the runner, which exits with the appropriate status. This manual browser
fixture runs separately from the unattended `*.checks.cjs` checks used by CI.
