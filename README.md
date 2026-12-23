# TrustGuard for OpenCode

[NeuralTrust TrustGuard](https://docs.neuraltrust.ai/trustguard/overview) runtime security for the
[OpenCode](https://opencode.ai) coding agent. The plugin sends prompts, tool calls and tool results to
TrustGuard's [`POST /v1/evaluate`](https://docs.neuraltrust.ai/trustguard/api/evaluate) and enforces the verdict
**before** a tool runs — the same logic as the TrustGuard plugins for
[Claude Code](https://github.com/NeuralTrust/trustguard-claude-code-plugin) and
[Cursor](https://github.com/NeuralTrust/trustguard-cursor-plugin).

| OpenCode event | Sent to TrustGuard as | Enforcement |
| --- | --- | --- |
| Before a tool runs (`tool.execute.before`) | `protocol: mcp`, `tools/call` with tool name + arguments, `direction: input` | `block` → tool call fails with a clear error the model sees · `ask` → OpenCode approval prompt (V2) · `transform` (mask) → MCP and file tools run with TrustGuard's masked arguments; `bash` commands are denied, as is an empty or missing mask |
| After a tool runs (`tool.execute.after`) | `protocol: mcp`, tool result, `direction: output` | `block` (e.g. indirect prompt injection) → result withheld · `transform` (DLP) → masked result from TrustGuard |
| User prompt (`chat.message` V1 / `session.prompt` V2) | `protocol: llm`, user message, `direction: input` | `block` → prompt is not sent to the model |

Works with **OpenCode V2** (`@opencode/plugin`, `id` + `setup`) and **OpenCode V1 ≥ 1.18.29**
(`@opencode-ai/plugin`, `server()`) from a single package. No runtime dependencies.

## Requirements

- A TrustGuard **collector key** (`tgk_…`). The SaaS base URL `https://trustguard.neuraltrust.ai` is the default. In the NeuralTrust console create a
  collector (Agent Security → Collectors), create its key on **Auth** and assign a policy. See
  [Collectors](https://docs.neuraltrust.ai/trustguard/concepts/collectors). Not needed on devices where the
  TrustSensor endpoint agent serves the hook (see [below](#with-the-trustsensor-endpoint-agent)).
- OpenCode V2, or OpenCode V1 1.18.29 or newer. In the official OpenCode builds, the plugin uses Bun's `fetch`.
  With OpenCode V2, or V1 1.19.4 or newer, that connection offers the hybrid post-quantum key exchange
  `X25519MLKEM768`, which NeuralTrust-hosted endpoints accept. V1 1.18.29 to 1.19.3 work normally, using a
  classical key exchange.

## Install

```sh
# OpenCode V2
opencode plugin add @neuraltrust/opencode-trustguard
```

or add it to `opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  // OpenCode V2
  "plugins": ["@neuraltrust/opencode-trustguard"],
  // OpenCode V1
  "plugin": ["@neuraltrust/opencode-trustguard"]
}
```

## Configure

Set the same environment variables used by the other TrustGuard hooks:

```sh
export TRUSTGUARD_API_KEY="tgk_…"                       # collector key (required)
export TRUSTGUARD_DATA_URL="https://trustguard.neuraltrust.ai"   # optional: this is the default (SaaS)
```

| Env var | File key | Default | Meaning |
| --- | --- | --- | --- |
| `TRUSTGUARD_API_KEY` | `api_key` | — | Collector key. **Without it (and without the TrustSensor broker) the plugin allows everything** and logs a warning. |
| `TRUSTGUARD_DATA_URL` | `data_url` | `https://trustguard.neuraltrust.ai` | TrustGuard base URL (serves `/v1/evaluate`). Change it only for another region or a self-hosted data plane (see the collector's **Connection** tab). |
| `TRUSTGUARD_FAIL_MODE` | `fail_mode` | `open` | When TrustGuard is unreachable, times out or returns non-200: `open` allows, `closed` denies. |
| `TRUSTGUARD_TRANSFORM_ACTION` | `transform_action` | _(ignored)_ | Accepted so existing files load; ignored. A mask is applied to MCP and file tool calls and to tool results, and denied for prompts and `bash` commands. |
| `TRUSTGUARD_TIMEOUT_MS` | `timeout_ms` | `5000` | Timeout for each evaluate call. |
| `TRUSTGUARD_CONSUMER_ID` | `consumer_id` | — | Optional `consumer_id` sent with every evaluation. |
| `TRUSTGUARD_BROKER` | `broker` | `auto` | `auto`: evaluate through the TrustSensor endpoint agent where it serves the hook. `off`: always use `api_key`. |
| `TRUSTGUARD_BROKER_ENDPOINT` | `broker_endpoint` | per OS | Replaces the broker's socket or pipe path (tests). |
| — | `report_notice` | `true` | Log report-only findings. |
| — | `max_content_bytes` | `262144` | Tool output is truncated to this size before evaluation. |
| — | `events` | all on | Disable events, e.g. `{ "tool.execute.after": false }` (`tool.execute.before`, `tool.execute.after`, `chat.message`). |

Values resolve as **env > plugin options > user file > managed file > default**:

- Plugin options: `{ "package": "@neuraltrust/opencode-trustguard", "options": { "fail_mode": "closed" } }` (V2) or
  `["@neuraltrust/opencode-trustguard", { "fail_mode": "closed" }]` (V1).
- User file: `~/.trustguard/opencode.json` (override with `TRUSTGUARD_OPENCODE_CONFIG`).
- Managed file (MDM): `/etc/trustguard/opencode.json`, `/Library/Application Support/TrustGuard/opencode.json` or
  `%ProgramData%\TrustGuard\opencode.json` (override with `TRUSTGUARD_OPENCODE_SYSTEM_CONFIG`). When it contains an
  `api_key` or a `broker` setting, the `api_key`, `data_url`, `fail_mode`, `broker` and `broker_endpoint` it sets cannot
  be overridden by the developer.

```json
{
  "data_url": "https://trustguard.neuraltrust.ai",
  "api_key": "tgk_…",
  "fail_mode": "closed"
}
```

## With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the plugin evaluates through its local broker
(`/var/run/trustsensor/broker.sock` on macOS, `/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker`
on Windows) before anything else. The agent authenticates the device to TrustGuard and states who ran the hook (the
MDM email of the OS account), so the device needs **no `tgk_…` key**. The broker gets the same `/v1/evaluate` body the
plugin would post, never the key.

| The broker | The plugin |
| --- | --- |
| Serves the hook | Uses TrustGuard's answer; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` / `unsupported` | Evaluates with `api_key` as before; without one, allows |
| Answers `unavailable` / `invalid_request`, or does not answer within `timeout_ms` | Applies `fail_mode` (it does not fall back to the key) |

On macOS and Linux the plugin uses the socket only if root (or the user running OpenCode) owns it and its directory,
and no one else can write to that directory. On Windows it connects to the pipe by name: Node cannot read a pipe's
owner. `"broker": "off"` (or `TRUSTGUARD_BROKER=off`) always uses the key. A `broker` setting in the managed file
locks it, as `api_key` does.

## Verdicts

| TrustGuard status | Tool call | Tool result | Prompt |
| --- | --- | --- | --- |
| `allow`, `skip` | runs | unchanged | sent |
| `report` | runs (finding logged) | unchanged | sent |
| `transform` (mask) | MCP and file tools: masked input applied; shell commands: denied (also denied if the mask is empty or missing) | replaced with TrustGuard's masked text, or withheld | not sent (OpenCode cannot rewrite a prompt) |
| `ask` | V2: OpenCode approval prompt · V1: blocked (V1 plugins cannot prompt) | unchanged (ask gates do not apply to output) | sent |
| `block` | fails with `TrustGuard blocked this action: <reason>` | withheld, model told to treat it as untrusted | not sent |

On V2 the `ask` prompt is a regular OpenCode permission request with action `trustguard`; `opencode run --auto`
auto-approves it, and non-interactive runs reject it.

### What the person and the model see

| TrustGuard answers | Text |
| --- | --- |
| `block` | `TrustGuard blocked this action: <reason>`, or `TrustGuard blocked this action` when TrustGuard gives no reason. A tool call fails with it. A withheld tool result is replaced by it, followed by the instruction to treat the result as untrusted |
| `ask` | `TrustGuard needs your approval: <reason>`, or `A TrustGuard policy needs your approval to continue.` when it gives none. V1: the tool call fails with it. V2: it is the `message` of the permission request |
| `transform` (mask) | `TrustGuard detected sensitive data`, and which control or detector found it, when the action is denied or a tool result is masked or withheld |

The reason is `evidence.reason` of the first finding that decided and has one, kept to one printable line of at most
1 KiB. It can name the control or the asset that blocked. Self-hosted TrustGuard older than v0.51.1 does not mark the
controls that did not run, so their internal code can show as the reason.

OpenCode decides where these texts show (checked with 1.19.6 and 2.6.7):

- **Failed or withheld tool call:** the model gets the text. The person sees it in `opencode run`, and in the terminal
  UI after opening the tool call.
- **Approval prompt (V2):** the terminal UI shows only `Call tool trustguard`, not the `message`. Clients that read the
  permission request from the server API get it.
- **Blocked prompt:** nothing reaches the model. The person sees OpenCode's own error (`Unexpected server error` or
  `UnexpectedStatus: 500`); the text is in OpenCode's server log.

## Logging

Messages are prefixed with `trustguard-opencode:` (OpenCode V1: via the app log, service `trustguard-opencode`;
V2: stderr / server log). Only the verdict, the status and the `trace_id` are logged, never content (nor what the
TrustSensor broker relays).

## Develop

```sh
npm install
npm run build
npm test        # node:test with a mocked fetch and a fake TrustSensor broker, no network
npm pack --dry-run
```

Load a local build in OpenCode V2 by pointing `plugins` at the package directory
(`"plugins": ["/path/to/trustguard-opencode-plugin"]`); in V1 re-export it from
`.opencode/plugin/trustguard.js`: `export { default } from "@neuraltrust/opencode-trustguard"`.

## Release

CI (`.github/workflows/ci.yml`) typechecks, builds and tests every pull request and push to `main` on Node 20
and 22. Pushing a tag `vX.Y.Z` that matches `package.json` runs `.github/workflows/release.yml`, which publishes to npm
with `npm publish --provenance --access public` through npm trusted publishing (OIDC, `id-token: write`); no npm
token is stored. Configure the trusted publisher on npmjs.com (repository `NeuralTrust/trustguard-opencode-plugin`,
workflow `release.yml`, environment `npm`) before the first tag.

## License

Apache-2.0
