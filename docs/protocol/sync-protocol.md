# Sync Protocol

The sync protocol is local-first and encrypted. Devices track filesystem changes, write durable local journal entries, encrypt packs/manifests, upload ciphertext, and coordinate manifest heads through the hosted service.

## Local State

Each device stores local state in SQLite:

- workspace config
- device ID
- encrypted local key cache metadata
- file index
- sync journal
- pending uploads
- pending downloads
- conflict records
- dependency state
- last known manifest generation

Raw workspace keys should live in OS secure storage when possible, not SQLite.

## Every-Save Semantics

Cordal should not block editor saves on network upload. The guarantee is:

```text
local save -> durable local journal -> async encrypted upload -> manifest commit
```

Once the daemon observes a saved state, it records work durably and retries until synced or until the user resolves an error.

## Watcher And Scanner

The daemon uses:

- platform filesystem watchers for low latency
- periodic scans for correctness
- debouncing for editor temp-file storms
- atomic-write detection
- rename detection where practical

The scanner is authoritative when watcher events are missed.

## Sync Lifecycle

### Initialize

```text
cordal init <folder>
```

Actions:

- classify as single project or projects folder
- create `.cordal.toml`
- generate workspace/project keys if new
- require recovery phrase setup
- ask once about dependency repair unless `--dependency-repair` is provided
- build initial encrypted manifest
- upload encrypted packs/manifests
- start daemon watch

`cordal init <folder>` prompts for setup choices when `--mode` or
`--dependency-repair` are omitted. Scripted installs can still pass
`--mode single-project|projects-folder` and `--dependency-repair manual|auto`
to avoid interactive stdin.

### Join

```text
cordal join <invite-or-workspace>
```

Actions:

- authenticate account
- generate device keys
- classify device type
- print a short verification code derived from the joining device ID and public device keys
- obtain wrapped workspace/project keys through approval or recovery
- download latest encrypted manifest
- materialize files locally
- start watch

### Commit

Actions:

- collect changed files from journal
- apply ignore rules
- chunk/pack/compress/encrypt
- upload encrypted packfiles to R2
- create encrypted manifest update
- include referenced opaque object IDs for garbage collection
- submit compare-and-swap commit to workspace Durable Object
- notify peers through WebSocket

### Pull

Actions:

- receive WebSocket event or poll
- download encrypted manifest
- verify signatures and generation
- download missing packs
- decrypt locally
- apply changes
- create conflicts instead of overwriting divergent local work

## Ignored Paths

Global never-sync defaults:

```text
.git/
node_modules/
.venv/
venv/
target/
dist/
build/
.next/
.nuxt/
.turbo/
.cache/
.gradle/
.DS_Store
Thumbs.db
*.pyc
```

Project config can add ignores. Removing a safe global ignore should require explicit confirmation.

## Env Files

`.env` and `.env.*` are synced by default because the initialized workspace is private encrypted content. No special secret-file mode is required.

## Git

`.git/` internals are not synced by default. Cordal syncs working tree files, including uncommitted and ignored-but-important local files. Git remotes remain responsible for repository history.

## Symlinks

Default behavior:

- sync symlink metadata when target is relative and safe
- do not follow symlink targets
- warn or block absolute symlinks
- warn or block symlinks escaping initialized scope

## Dependency Repair

During setup, users approve whether Cordal may repair dependencies automatically.

Detected commands:

```text
pnpm-lock.yaml -> pnpm install
package-lock.json -> npm install
yarn.lock -> yarn install
bun.lockb or bun.lock -> bun install
uv.lock -> uv sync
poetry.lock -> poetry install
go.mod/go.sum -> go mod download
Cargo.lock -> cargo fetch
Gemfile.lock -> bundle install
```

Commands run locally only. If the detected command changes, Cordal asks again.

## Cross-Platform Path Rules

The protocol must preserve original case but detect collisions across:

- case-sensitive filesystems
- case-insensitive filesystems
- Windows reserved names
- trailing spaces/dots
- path length constraints
- executable bit differences

Conflicts are surfaced rather than silently rewritten.
