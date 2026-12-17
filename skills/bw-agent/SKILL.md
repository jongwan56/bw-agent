---
name: bw-agent
description: Use Bitwarden or Vaultwarden for saved logins, passwords, passkeys, TOTP codes, API keys, and other secrets. Use when signing in to websites or applications, running authenticated commands, retrieving credentials, or creating and updating vault items.
---

# bw-agent

Use `bw-agent` to find, inject, and manage credentials while keeping secret values out of the agent's context.

## Principles

- Find credentials with `bw-agent list`. Use `bw-agent pipe` or `bw-agent run` to pass them to a trusted process.
- Never expose passwords, TOTP codes, private keys, or hidden field values in conversation output, logs, or command arguments. Avoid commands that print their input or environment.
- Match the credentials to the intended service, account, and vault. Ask the user when the intended account is ambiguous.
- Diagnose failures through `bw-agent`. Do not fetch raw vault items directly from the underlying API.

## Vault selection

Use the default profile unless the task requires a specific vault.

```sh
bw-agent profiles
bw-agent status
bw-agent status --profile work
```

Pass `--profile <name>` to any command to select a vault. Keep the same profile throughout a related operation.

## Finding credentials

Search by destination URL or service name. Remove credentials and tokens from URLs before passing them as arguments.

```sh
bw-agent list --url "https://example.com/login"
bw-agent list --search "example"
bw-agent list --type note --search "API"
```

Check the returned metadata, including `hasPassword`, `hasTotp`, `passkeys`, and `fieldNames`, to identify the item and available authentication methods. The `uris` field shows web origins only. Use the item's ID for subsequent operations.

For shared vaults, narrow the search by organization and collection.

```sh
bw-agent orgs
bw-agent collections --org "Acme"
bw-agent list --org "Acme" --collection "Engineering"
```

By default, URL and text searches sync and retry once when no matches are found. Run `bw-agent sync` to pick up recent changes.

## Injecting credentials

### Standard input

Use `bw-agent pipe` to render credentials directly into a trusted command's standard input. Replace the example command names and item IDs with the actual tools and selected item.

```sh
bw-agent pipe --item "<item-id>" -- json-consumer <<'EOF'
{
  "username": {{username_json}},
  "password": {{password_json}}
}
EOF
```

For browser automation, use a tool that accepts scripts or structured input through stdin. Adapt the selectors and API calls to the active page and automation tool.

```sh
bw-agent pipe --item "<item-id>" -- browser-script-runner <<'EOF'
await page.fill('input[name="username"]', {{username_json}});
await page.fill('input[name="password"]', {{password_json}});
await page.click('button[type="submit"]');
EOF
```

| Placeholder | Value |
| --- | --- |
| `{{username}}` | Login username |
| `{{password}}` | Login password |
| `{{totp}}` | Current TOTP code |
| `{{notes}}` | Item notes |
| `{{field:Name}}` | Named custom field |
| `{{item_id}}` | Item ID |

Choose the encoding for the destination.

- `_json` produces a JSON string literal with surrounding quotes. Use it for JSON values and JavaScript expressions.
- `_jsstr` produces a JavaScript string literal escaped for embedding inside a JSON string.
- No suffix inserts the raw value. Use it only when the destination expects plain text.

For custom fields, place the suffix before the colon, as in `{{field_json:API Key}}`.

### Environment variables

Use `bw-agent run` for commands that accept credentials through environment variables.

```sh
bw-agent run --item "<item-id>" \
  --field "API Key=SERVICE_API_KEY" \
  -- service-cli whoami
```

The child receives `BW_AGENT_ITEM_ID` and, when available, `BW_AGENT_USERNAME`, `BW_AGENT_PASSWORD`, `BW_AGENT_TOTP`, and `BW_AGENT_NOTES`.

Repeat `--field "FieldName=ENV_VAR"` to map additional custom fields.

## Two-factor authentication

When a site requests an authenticator code and the selected item has `hasTotp: true`, inject `{{totp_json}}` directly into the verification step.

```sh
bw-agent pipe --item "<item-id>" -- browser-script-runner <<'EOF'
await page.fill('input[autocomplete="one-time-code"]', {{totp_json}});
await page.click('button[type="submit"]');
EOF
```

Generate the code immediately before submission. If it expires, request a fresh one.

## Passkeys

Use `withPasskey` from `bw-agent/passkey` for passkey authentication in browsers with a compatible Chrome DevTools Protocol (CDP) session.

```js
import { withPasskey } from 'bw-agent/passkey';

await withPasskey(
  (method, params) => cdpSession.send(method, params),
  '<item-id>',
  async () => {
    await page.click('<passkey-button-selector>');
  },
  { rpId: 'example.com' },
);
```

Use the CDP session for the final sign-in page. Start the authentication request inside the callback, then verify that the site completed sign-in. For a non-default vault, include `profile` in the options.

## Creating credentials

Pass JSON to `bw-agent create` through stdin. For a new account, use `generatePassword` to generate and store the password. Use the returned item ID to inject it into the registration form.

```sh
bw-agent create <<'EOF'
{
  "type": "login",
  "name": "Example",
  "username": "user@example.com",
  "uris": ["https://example.com"],
  "generatePassword": true
}
EOF
```

Specify password requirements when necessary.

```json
{
  "generatePassword": {
    "length": 32,
    "special": true
  }
}
```

When assigning collections, specify their organization in the same create request. All collections must belong to that organization.

```json
{
  "organization": "Acme",
  "collections": ["Engineering"]
}
```

For API keys and other standalone secrets, use a secure note with hidden custom fields.

```json
{
  "type": "note",
  "name": "Example API",
  "fields": [
    {
      "name": "API Key",
      "value": "<secret>",
      "type": "hidden"
    }
  ]
}
```

When saving a secret produced by another tool, transfer it directly into the JSON input through a trusted process without printing it.

## Updating credentials

Pass the item ID and only the properties that need to change to `bw-agent update`.

```sh
bw-agent update --item "<item-id>" <<'EOF'
{
  "username": "new-user@example.com"
}
EOF
```

Custom fields merge by name. Omitting the type preserves an existing field's type. Use `"type": "hidden"` for new secret fields.

When rotating a password, preserve access to the existing credential until the service confirms the change.

## Troubleshooting

```sh
bw-agent status
bw-agent sync
bw-agent --help
bw-agent list --help
```

Check the selected profile and vault status first. If the vault is unavailable or locked, report the specific problem and follow the user's configured recovery procedure.

If initial setup or interactive credential entry is required, direct the user to the installation instructions. Never ask them to paste a master password or vault API secret into the conversation.
