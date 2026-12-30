# TrustGuard for GitHub Copilot

TrustGuard evaluates GitHub Copilot agent lifecycle events before they continue.
It supports Copilot CLI and Copilot Agent mode in VS Code. Inline code
completions do not expose hooks and are outside this plugin's scope.

## Events

| Copilot hook | TrustGuard evaluation | Control |
| --- | --- | --- |
| `userPromptTransformed` | LLM input (the user-authored prompt) | On block, replaces the model-facing text with a policy notice |
| `preToolUse` | Shell input or MCP `tools/call` | `allow`, `ask`, or `deny`; a mask rewrites MCP and file tool arguments (`modifiedArgs`) and denies shell commands |
| `postToolUse` | MCP-style tool result | Marks blocked output as untrusted context; a mask rewrites the result (`modifiedResult`) |
| `postToolUseFailure` | MCP-style tool result with `isError` | On block or mask, adds untrusted context |

The plugin does not register `userPromptSubmitted`. Copilot drops command-hook
output for that event, including `decision: "block"`, so it cannot change what
the model sees. Registering it next to `userPromptTransformed` would store two
prompt events for every message. `userPromptTransformed` is the event the
plugin and the MDM policy hooks send: its `modifiedTransformedPrompt` output is
what Copilot substitutes before the model call. See
[Enterprise deployment](./docs/enterprise.md).

`userPromptTransformed` evaluates the user-authored `prompt` field. Copilot's
schema defines that as the text after `userPromptSubmitted`, and
`transformedPrompt` as the model-facing copy with runtime blocks added
(`<current_datetime>`, `<system_reminder>`, and the session-state tags inside
them). Those blocks contain context-window ids and similar values, which a
data-loss policy flags on every turn, so they are not sent to TrustGuard.
When `prompt` is absent the hook removes those well-formed Copilot blocks from
`transformedPrompt` (or `transformed_prompt`) and evaluates what remains.
Other tags are left as the user wrote them. A block still replaces the whole
model-facing prompt. On a TrustGuard `block`, or when `fail_mode` is `closed`
and the data plane errors or times out, the hook prints:

```json
{"modifiedTransformedPrompt":"[Message blocked by your organization's security policy]"}
```

On allow, including `fail_mode: open` after an error, it prints `{}` and
Copilot keeps the transformed prompt. `ask` and report-only verdicts do not
rewrite the prompt: this hook cannot raise an approval prompt. A mask
(`transform`) verdict is treated as a block on the prompt: Copilot cannot rewrite
it, so the original text is never forwarded.

### Mask (`transform`) verdicts

`transform_action` is accepted in config files and ignored for masks. A mask is applied where Copilot supports it and denied otherwise.

| Surface | Mask |
| --- | --- |
| Prompt | denied: the model-facing prompt is replaced by the policy notice |
| Tool call | Copilot CLI `preToolUse`: MCP and file tools: masked arguments applied through `modifiedArgs`; shell commands: denied. VS Code-compatible `PreToolUse`: denied, the docs show no argument rewrite. Denied too if `transformed_payload` is missing, empty or has no arguments object |
| Tool result | Copilot CLI `postToolUse`: masked text applied through `modifiedResult`. VS Code-compatible `PostToolUse`: marked untrusted, the tool already ran |

Hook metadata is preserved in `attributes.copilot`. Prompt and tool bodies are
not copied there; they travel only in the evaluate payload. The source is
stamped as `attributes.source.application=copilot-plugin`. `consumer_id` is
sent only when configured explicitly.

### MCP tool names

Copilot CLI names an MCP tool `<server>-<tool>`. The hook sends TrustGuard the
server's own tool name and `attributes.copilot.tool_name` as
`mcp__<server>__<tool>`; `toolName` stays as Copilot sent it. Both halves can
contain `-`, so the server is looked up, in this order, in:

1. `mcp-config.json` in `$COPILOT_HOME` or `~/.copilot`, installed plugins, the
   `mcp.json` of your VS Code and VS Code Insiders profiles, and Copilot's
   built-in servers.
2. `.mcp.json`, `.github/mcp.json` and `.vscode/mcp.json`, from the working
   directory up to the repository root.

If none of them has the server, the text before the first `-` is the server and
the rest is the tool. The hook keeps only the server names from these files,
not their commands, URLs or credentials.

### Images and documents

The hook sends TrustGuard the files the text of an event does not show, as
`payload.attachments`, so a Document Analyzer Control can read them:

| The file | When it is evaluated | On a block |
| --- | --- | --- |
| Image or document (PDF, Word, Excel, PowerPoint) read with `view` | `preToolUse`, before the read | The read is denied |
| Image or document sent with a prompt: attached, pasted or mentioned with `@path` | `userPromptTransformed` | The prompt is replaced by a notice that covers its files |

The prompt event does not carry its files. The hook takes them from the session
log Copilot keeps in `$COPILOT_HOME/session-state/<session>/events.jsonl`
(`~/.copilot` by default), where they appear about 60 ms after the hook starts.

A text file needs no attachment: `postToolUse` evaluates its content. A mask
on a file is applied as a deny. These evaluations may take up to 20 seconds.
A file that cannot be sent follows `fail_mode`, and the event states the reason
in `attributes.copilot.attachment_error`. A file read with `view` is a second
evaluation, as model input (`protocol: llm`), after the one of the tool call.

### Prompt blocking limits

The hook contract was verified on Copilot CLI 1.0.115 and VS Code 1.147
(Agent Host) with a plugin of this shape. CLI and VS Code versions earlier
than those are untested.

- The turn still runs. The model replies to the notice. This does not stop the
  turn the way `decision: "block"` would, and command hooks cannot enforce that
  decision on a prompt.
- The original text stays in local session history (`user.message.content`). It
  is not sent to the model. The notice stays in the conversation the model
  sees, so a later turn may echo it.
- Messages sent while the agent is busy (steering) skip this hook until VS Code
  ships a runtime >= 1.0.115
  ([github/copilot-cli#4640](https://github.com/github/copilot-cli/issues/4640);
  the fix is in
  [microsoft/vscode#350312](https://github.com/microsoft/vscode/pull/350312),
  and the 1.149 release bundles SDK 2.0.3, but 1.149 is not released). Copilot
  CLI >= 1.0.115 already runs the hook for those messages. Set VS Code
  `chat.requestQueuing.defaultAction` to `"queue"` so a follow-up waits instead
  of steering around the hook (ENG-1696).
- Hooks are registered with `bash` and `powershell` only. Copilot's command-hook
  schema has no `cmd` key (`bash`, `powershell`, and a cross-platform `command`
  fallback). An unknown key can cause that hook item to be dropped.
  `trustguard/hooks/trustguard-hook.cmd` is an unreferenced polyglot fallback,
  not a schema field. Windows uses the `powershell` entry, as the other events do.
- An editor extension that returns `decision: "block"` from
  `onUserPromptSubmitted` was ruled out: it needs per-folder user approval,
  cannot be pre-approved with MDM, and needs experimental mode in the CLI
  ([github/copilot-cli#5575](https://github.com/github/copilot-cli/issues/5575)).
  `COPILOT_ALLOW_ALL` would approve every tool, not just this hook.

## Install as a plugin

The distributable plugin lives in [`trustguard/`](./trustguard):

```bash
copilot plugin marketplace add NeuralTrust/trustguard-copilot-plugin
copilot plugin install trustguard@neuraltrust
```

For local development:

```bash
make install-local
copilot plugin install ./trustguard
```

Create `~/.trustguard/copilot.json`:

```json
{
  "data_url": "https://your-trustguard-data-plane",
  "api_key": "tgk_REPLACE_ME",
  "fail_mode": "open"
}
```

Environment variables override user configuration:

- `TRUSTGUARD_DATA_URL`
- `TRUSTGUARD_API_KEY`
- `TRUSTGUARD_FAIL_MODE` (`open` or `closed`)
- `TRUSTGUARD_TIMEOUT_MS`
- `TRUSTGUARD_TRANSFORM_ACTION` (`ask`, `deny`, or `allow`; accepted but ignored for masks)
- `TRUSTGUARD_CONSUMER_ID`
- `TRUSTGUARD_BROKER` (`auto` or `off`)

## With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the hook evaluates through its
local broker (`/var/run/trustsensor/broker.sock` on macOS,
`/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker` on
Windows) before anything else. The agent authenticates the device to
TrustGuard and states who ran the hook (the MDM email of the OS account), so
the device needs no `tgk_…` key. The broker evaluates in the team's GitHub
Copilot integration, the one a `tgk_…` key would belong to. Copilot CLI and
VS Code Agent mode both go through it.

| The broker | The hook |
| --- | --- |
| Serves Copilot | Uses TrustGuard's answer; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` | Evaluates with `api_key` as before; without one, applies `fail_mode` as before |
| Answers `unavailable` | Applies `fail_mode` (it does not fall back to the key) |

The hook uses the socket only if root owns it and its directory; on Windows,
only a pipe the system owns. It never sends its `api_key` to the broker.
`"broker": "off"` (or `TRUSTGUARD_BROKER=off`) always uses the key. A
`broker` setting in the managed file locks it, as `api_key` does. Agent side:
TrustSensor `docs/broker.md`.

## Enterprise deployment

The Kandji scripts under [`mdm/kandji/`](./mdm/kandji) install:

- `/Library/Application Support/TrustGuard/bin/trustguard-copilot`
- `/Library/Application Support/TrustGuard/copilot.json`
- `/usr/local/bin/trustguard-policy-hook`
- `/etc/github-copilot/policy.d/10-trustguard.json`

The policy hooks call the wrapper rather than an absolute collector path, so the
same file works on macOS and Linux. See
[`docs/enterprise.md`](./docs/enterprise.md) for per-platform paths.

Copilot CLI policy hooks are machine-wide, load before other hooks, and cannot
be disabled by repository settings. VS Code hooks are currently preview and can
be governed by VS Code enterprise policy.

Copilot cloud coding-agent jobs only load hooks committed under
`.github/hooks/*.json`; they do not receive local plugins, user hooks, MDM
files, or policy hooks, so this plugin's prompt redaction does not apply
there. Reaching TrustGuard from cloud also requires an administrator firewall
allow rule.

A managed configuration (one with an `api_key` or a `broker`) at the standard
path takes precedence over the user file and the environment. Set
`timeout_ms` and `max_content_bytes` there too: user values are ignored.

## Failure behavior

The marketplace bootstrap exits successfully when installation or execution
fails, so an incomplete personal install cannot brick Copilot, whose
`preToolUse` command hooks fail closed on non-zero exits. What it prints while
no binary can run (first run while the download is in progress, unsupported
OS or architecture, missing checksum, unwritable install directory) follows
`fail_mode`, resolved as the binary does: with `fail_mode: closed` it emits the
same deny output as the binary for `userPromptTransformed`, `preToolUse`,
`postToolUse` and `postToolUseFailure`; otherwise it prints `{}` and Copilot allows the event. With
`fail_mode: closed` and no binary that can run, every event stays denied.

Enterprise policy hooks replace the prompt, deny `preToolUse` and mark
`postToolUse` and `postToolUseFailure` output as untrusted if the collector
process itself fails. TrustGuard's configured
`fail_mode` controls normal data-plane errors returned by the collector, and
answers that carry no verdict. For
`userPromptTransformed`, `closed` replaces the model-facing prompt with the
policy notice; `open` leaves it unchanged.

## Development

```bash
make test
make lint
make build
make dist VERSION=0.1.0
```

Releases use the same prepare/publish state machine as the other TrustGuard IDE
plugins: merging a release pin PR triggers tag and GitHub Release publication.
