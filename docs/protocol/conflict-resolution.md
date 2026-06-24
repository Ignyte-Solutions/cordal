# Conflict Resolution

Cordal prioritizes no data loss over clever merging. The first production release should keep both divergent versions and surface conflicts clearly.

## Baseline Rule

Never silently overwrite divergent local work.

When two devices edit the same file from the same parent version, Cordal keeps both versions:

```text
src/app.ts
src/app (conflict from Desktop 2026-06-19 15-32).ts
```

Exact conflict filenames should be generated locally and avoid leaking original names to the server.

## Version Model

Each manifest entry tracks:

- file ID
- encrypted path
- content reference
- logical file version
- parent version
- last writer device ID
- key generation

If two updates share the same parent but have different content, they conflict.

## Conflict Types

The daemon must detect:

- same file edited on two devices
- file edited on one device and deleted on another
- folder/file path collision
- case-insensitive path collision
- Windows reserved-name collision
- trailing space/dot path collision
- rename versus edit
- symlink target conflict
- binary file changed on two devices
- dependency lockfile conflict

## CLI Commands

Conflict commands:

```text
cordal conflicts list
cordal conflicts show <id>
cordal conflicts keep-local <id>
cordal conflicts keep-remote <id>
cordal conflicts keep-both <id>
cordal conflicts resolved <path>
```

`cordal status` must summarize unresolved conflicts.

## Dashboard Behavior

Dashboard can show conflict counts and affected workspace/scope IDs. It must not show plaintext paths unless it has a client-side decrypted view, which is not required for first production release.

## Automatic Merges

Automatic text merges are not part of the first production release. Developers already have merge tools once both files exist locally.

Future merge helpers may be added as local-only tools:

```text
cordal conflicts mergetool <id>
```

## Dependency Conflicts

Lockfile conflicts should be kept as both versions and mark dependency state as blocked until resolved. Cordal must not run dependency repair on a conflicted lockfile.

## Delete Conflicts

If one device deletes a file while another edits it, keep the edited file and create a conflict/tombstone record. The user resolves whether deletion or edit wins.

## Conflict Safety

Conflict resolution actions must be journaled locally before changing files. If resolution sync fails, the local decision must be retried rather than lost.
