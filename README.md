# bw-agent

Use Bitwarden or Vaultwarden credentials in trusted tools while keeping raw values out of ordinary agent output.

The CLI and daemon are Rust executables. The optional JavaScript passkey helper requires fresh OS approval for every sign-in request.

Designed for **Bitwarden Cloud** (`bitwarden.com`, `bitwarden.eu`), **Bitwarden Self-Hosted**, and **Vaultwarden** via the official [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw serve`). Builds from source with Cargo.

## Why `bw-agent`?

When AI coding or browser agents log in to websites, rotate API tokens, or run authenticated CLIs, naively calling `bw get password` dumps raw secrets straight into the model's context window, transcripts, and tool logs.

`bw-agent` keeps secrets out of the agent's context by default:

- **Metadata-only discovery (`list`, `orgs`, `collections`)** — agents inspect item IDs, names, usernames, web origins, organizations, collections, TOTP/passkey presence, and custom field names without returning password, TOTP seed or hidden value fields.
- **Direct secret injection (`pipe`, `run`)** — renders templates directly into a target command's stdin or injects credentials into a child process's environment, while stream-redacting any echoed secret values from stdout/stderr.
- **Multi-profile vaults (`--profile`)** — run separate personal and team/company Bitwarden or Vaultwarden vaults side by side with isolated `BITWARDENCLI_APPDATA_DIR`, Keychain namespaces, loopback ports, and macOS LaunchAgents.
- **Passkey sign-in over CDP (`withPasskey`)** — requests OS confirmation for one sign-in on the current top-level page through a compatible Chrome DevTools Protocol (CDP) session. The host signs locally. The helper never activates the browser.
- **Vault writes (`create`, `update`)** — create items with auto-generated strong passwords (`generatePassword: true`) or save into specific organizations and collections by name or ID.

## Installation

### Homebrew (recommended on macOS)

```sh
brew install jongwan56/tap/bw-agent
bw-agent --help
```

Homebrew builds the Rust CLI and installs the official Bitwarden CLI (`bw`) automatically. If Homebrew asks for trust, review the [formula](https://github.com/jongwan56/homebrew-tap/blob/main/Formula/bw-agent.rb), run `brew trust --formula jongwan56/tap/bw-agent` and retry the install.

Continue with [Quick Start](#quick-start) to connect your vault. The [agent skill](#agent-skill) is included. For the optional JavaScript passkey helper, follow the [Node.js setup](#nodejs-wrapper-and-libraries).

### Build from source

- **Rust** stable, Cargo and the platform linker to build from source
- **Node.js** `>= 20` for npm installation, JS integrations and the integration tests only
- **Bitwarden CLI (`bw`)** installed on `PATH` (e.g. `brew install bitwarden-cli` or `npm i -g @bitwarden/cli`)
- **macOS** for native Keychain access & `launchd` LaunchAgent automation and managed `bw-agent serve`. Other platforms require a separately managed, unlocked `bw serve` instance.

Clone the source repository.

```sh
git clone https://github.com/jongwan56/bw-agent.git
cd bw-agent
```

### Standalone CLI

```sh
cargo install --locked --path .
bw-agent --help
```

Cargo installs `bw-agent` in its bin directory. With a standalone Bitwarden CLI, you can run it without Node.js. For a local build only, use `cargo build --release --locked --bin bw-agent`. Choose a stable installation path before registering a LaunchAgent.

### Node.js wrapper and libraries

For development, [clone the source repository](#build-from-source) and run these commands in the checkout. The test script builds the CLI and native Node addon.

```sh
npm test
npm link
```

To import the helper from another Node project, run the second link step **in that project**.

```sh
npm link bw-agent
node --input-type=module -e "import { withPasskey } from 'bw-agent/passkey'; console.log(typeof withPasskey)"
```

Alternatively, run `npm pack` in the checkout and install the resulting archive in your project with `npm install /path/to/bw-agent-0.1.0.tgz`. The package install script builds the native components with Cargo. The npm wrapper runs the same Rust CLI.

### Upgrading

Existing profiles and environment overrides are shared with the JS SDK. Reinstall managed LaunchAgents after switching binaries. The daemon refuses a mismatched signed-in account or server. **Upgrade notice.** Keychain entries are now scoped to the effective server URL, service prefix and email. Run `bw-agent keychain-set --profile <name> --tty` again after upgrading from an unscoped installation or moving to a new server. Old entries are left untouched. Use a fresh profile and data directory when changing servers.

## Checks

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked
npm test
```

The optional local Chrome test requires an installed Chrome and Playwright Core. It launches a disposable headless instance, uses a synthetic key, simulates OS denial and approval, and checks the origin, challenge, signature and cleanup. It never grants a login session.

```bash
npm install --prefix target/browser-test --ignore-scripts playwright-core@1.66.0
NODE_PATH="$PWD/target/browser-test/node_modules" node --test integration/browser.test.mjs
```

## Quick Start

Run setup in your own terminal. Shell examples use Bash unless marked PowerShell.

### 1. Initialize a profile

```bash
# Personal vault (Bitwarden Cloud or self-hosted Vaultwarden)
bw-agent init --profile personal --server https://vault.bitwarden.com --email you@example.com --default

# Optional: add a second profile for your company / team vault
bw-agent init --profile work --server https://vault.company.com --email you@company.com
```

Choose a unique profile name. Names that differ only in case conflict. Use a server base URL without embedded credentials, a query string or a fragment. For Bitwarden EU use `https://vault.bitwarden.eu`.

Each profile gets the following defaults.

- its own config file at `~/.config/bw-agent/profiles/<name>.json` (`0600` on Unix)
- an isolated Bitwarden CLI data dir at `~/.config/bw-agent/bw-data/<name>`
- its own loopback port (`18087`, `18088`, ...)
- its own macOS Keychain service prefix (`io.github.bw-agent.<name>`) and LaunchAgent label

On Linux and Windows, continue with [a separately managed server](#linux-and-windows). On macOS, follow steps 2 and 3 for each managed profile.

### 2. Store credentials in macOS Keychain

Find your personal API key in the Bitwarden web vault. Run the following in your own terminal and enter the client ID, client secret and master password at the prompts. Keep these values out of agent sessions.

```bash
bw-agent keychain-set --profile personal --tty
```

On macOS, omitting `--tty` opens native hidden macOS password dialogs.

### 3. Install & start the background `bw serve` daemon (macOS)

```bash
bw-agent daemon install --profile personal
bw-agent status --profile personal
```

For foreground debugging on macOS, run the following in place of installing a LaunchAgent.

```bash
bw-agent serve --profile personal
```

### Linux and Windows

Run the official [Bitwarden CLI](https://bitwarden.com/help/cli/) yourself in a dedicated terminal. The examples assume a new personal profile with the default data directory, US server and port 18087. Substitute the `bwDataDir`, `serverUrl` and `port` from `bw-agent profiles` for your profile. Keep the server on a trusted single-user machine.

On Linux, run the following in Bash.

```bash
(
  set -e
  export BITWARDENCLI_APPDATA_DIR="$HOME/.config/bw-agent/bw-data/personal"
  mkdir -p -m 700 "$BITWARDENCLI_APPDATA_DIR"
  bw config server https://vault.bitwarden.com
  BW_SESSION="$(bw login --raw)"
  export BW_SESSION
  bw serve --hostname 127.0.0.1 --port 18087
)
```

On Windows, use a new PowerShell session.

```powershell
$env:BITWARDENCLI_APPDATA_DIR = Join-Path $HOME ".config/bw-agent/bw-data/personal"
New-Item -ItemType Directory -Force -Path $env:BITWARDENCLI_APPDATA_DIR | Out-Null
bw config server https://vault.bitwarden.com
if ($LASTEXITCODE -ne 0) { throw "Server setup failed" }
try {
    $env:BW_SESSION = bw login --raw
    if ($LASTEXITCODE -ne 0 -or !$env:BW_SESSION) { throw "Login failed" }
    bw serve --hostname 127.0.0.1 --port 18087
} finally {
    Remove-Item Env:BW_SESSION -ErrorAction SilentlyContinue
}
```

For an already signed-in vault, skip `bw config server` and replace `bw login --raw` with `bw unlock --raw`. Keep the terminal open while using the vault. In another terminal, run `bw-agent status --profile personal` to verify the connection. Stop the server with Ctrl+C when finished.

## CLI Usage

Pass `--profile <name>` (or `-p <name>`, or `BW_AGENT_PROFILE=<name>`) before or after any command. When omitted, the default profile is used. A selected profile must exist, even with port or file overrides. With no profiles and no selection, set `BW_AGENT_CONFIG_FILE` or `BW_AGENT_PORT` for a standalone connection. A port alone does not verify the server or account.

For separately managed instances, configure an explicit base URL before logging in (for example `bw config server https://vault.bitwarden.com`). If a profile specifies a server, a missing, null or mismatched server URL in the status response stops the operation. A null base URL cannot identify a particular cloud region or custom endpoint.

### Discovery (metadata can contain personal information)

```bash
bw-agent profiles
bw-agent status
bw-agent sync
bw-agent orgs
bw-agent collections --org "Acme Corp"
bw-agent list --url "https://github.com/login"
bw-agent list --search "cloudflare"
bw-agent list --org "Acme Corp" --collection "Engineering"
```

URL matching and search use the original stored URIs. The `uris` output contains only HTTP(S) origins (scheme, host and optional port). Regex entries, non-web schemes and unparseable URIs are omitted. Avoid putting sensitive URLs in command arguments.

The `readOnly` and `hidePasswords` fields from `collections` are `null` when the server omits those permissions. Treat them as unknown.

### Pipe secrets into stdin (`pipe`)

Ideal for browser automation, JSON-stdin tools, or scripts that evaluate code without exposing raw values in shell arguments or logs:

```bash
bw-agent pipe --item "<item-id>" -- your-tool --stdin <<'EOF'
{"username": {{username_json}}, "password": {{password_json}}}
EOF
```

Supported placeholders:
- `{{username}}`, `{{password}}`, `{{totp}}`, `{{notes}}`, `{{item_id}}`, `{{field:Custom Field Name}}`
- Suffix `_json`: JSON string literal (includes surrounding quotes, safe inside JSON or JS expressions)
- Suffix `_jsstr`: double-escaped string contents (safe inside a JS string embedded in JSON)

Stdout and stderr of the child process are passed through a chunk-safe redactor that replaces any known secret values from the item with `[REDACTED]`.

### Run commands with secrets in environment (`run`)

```bash
bw-agent run --item "<item-id>" --field "API Key=MY_API_KEY" -- \
  your-api-client whoami
```

Injected environment variables:
- `BW_AGENT_ITEM_ID`, `BW_AGENT_USERNAME`, `BW_AGENT_PASSWORD`, `BW_AGENT_TOTP`, `BW_AGENT_NOTES`
- Legacy aliases `VW_*` are also exported for drop-in compatibility.
- Any `--field "FieldName=ENV_VAR"` mapping exports that custom field into `ENV_VAR`.

### Structured identity

`profiles` lists vault connections. The singular `profile` command reads or updates a JSON document stored in a vault note. Set `--profile-item-id` during init to point to a note containing `{"schema_version":1,"identity":{"name":"Example"}}`. Use `bw-agent profile get identity.name` to read one property. Supply a JSON object keyed by dotted paths on stdin to `profile set`.

The optional `--sensitive-item-id` selects a separate item. **`profile get --sensitive` prints the requested field in clear text.** Keep it out of agent transcripts and logs.

### Create & update vault items

Create a new login with a strong generated password (the password is generated inside `bw-agent`, stored in the vault, and never printed):

```bash
bw-agent create --profile work <<'EOF'
{
  "name": "Example SaaS",
  "organization": "Acme Corp",
  "collections": ["Engineering"],
  "username": "ops@company.com",
  "uris": ["https://app.example.com"],
  "generatePassword": true
}
EOF
```

When assigning collections, include `organization` or `organizationId`. Each collection must belong to that organization and be visible to the selected account. Use `collections` for names or IDs, or `collectionIds` for IDs only.

A TOTP alone selects a login item. Notes reject login properties. Specify either a password or password generation. Organization and collection selection are available on creation only.

Updates merge custom fields by name. Field lookups for injection, sensitive reads and updates reject duplicate matches. Omitting the type preserves an existing text or hidden field's type. New fields default to text. Unknown properties, unsupported field types, ambiguous names and updates with no effective change fail before the vault write.

Update an existing item:

```bash
bw-agent update --item "<item-id>" <<'EOF'
{
  "fields": [{"name": "API Token", "value": "tok_live_...", "type": "hidden"}]
}
EOF
```

## Browser integration

The `withPasskey` export accepts a trusted CDP sender and a callback which starts a single request. Use it on the final sign-in document. The caller controls browser launch, tab selection, visibility and focus. The OS can present its own foreground dialog. No Bitwarden desktop app, browser extension or separate bw-agent PIN is required.

| Platform | Device owner check |
|---|---|
| macOS | [LocalAuthentication](https://developer.apple.com/documentation/LocalAuthentication/LAPolicy/deviceOwnerAuthentication) chooses Touch ID, Apple Watch or the Mac account password. |
| Windows | [UserConsentVerifier](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync) requires an active console window. Hosts without a matching console cannot approve. |
| Linux | The passkey helper refuses signing. No device owner verifier is configured. |

The browser integration requires the compiled Node addon. OS verification is separate from unlocking the vault. Cancellation, a changed document, incompatible credentials or an expired request stop the operation. An already visible OS dialog may remain until dismissed or timed out. The helper requests fresh verification on the next attempt.

The supported scope is one counterless, syncable credential on a secure top-level page, with localhost available for tests. Start a new operation after navigation. Conditional mediation, embedded frames, PRF and large-blob requests are outside this scope. A successful callback and signature alone do not prove a website accepted the login.

See [SECURITY.md](SECURITY.md) for the trust model, test coverage and release criteria.

## Agent Skill

Symlink or copy the directory containing [SKILL.md](skills/bw-agent/SKILL.md) into your agent’s skills directory (for example `~/.agents/skills/bw-agent`). In a source checkout, the directory is `skills/bw-agent`. For Homebrew installations, use the following command to print its path.

```sh
echo "$(brew --prefix bw-agent)/share/bw-agent/skills/bw-agent"
```

## Security Model & Threat Boundaries

`bw-agent` is designed for a **single-user developer workstation** where the user trusts their local OS account and wants to prevent **accidental secret leakage into LLM context windows, tool outputs, and conversation transcripts**.

- **Loopback `bw serve`:** Each profile runs `bw serve` bound strictly to `127.0.0.1:<port>` (unauthenticated loopback HTTP, as provided by the official Bitwarden CLI). Any local process running as the same OS user can reach `127.0.0.1:<port>`. Do not use on untrusted multi-tenant hosts.
- **Best-effort output redaction:** `pipe` and `run` redact literal matches of item secrets (including across stream chunk boundaries). Redaction prevents accidental leaks; it is not a sandbox against a malicious child process that deliberately encodes or exfiltrates secrets (e.g. Base64-encoding an env var).
- **Keychain and subprocesses.** Keychain setup uses native macOS APIs for storage. The daemon supplies the master password to `bw unlock` through its environment and gives `bw serve` the resulting session. `pipe` and `run` pass secrets via stdin or child process environment variables rather than `argv`.

## License

[MIT](LICENSE)
