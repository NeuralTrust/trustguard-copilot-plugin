# Enterprise deployment

## Local Copilot CLI

Deploy three files per machine: the collector binary, the managed configuration,
and the policy hook file under `/etc/github-copilot/policy.d/` (on Windows,
`C:\ProgramData\GitHub\Copilot\policy.d\`). Policy hooks are loaded before user,
repository, and plugin hooks and cannot be disabled by `disableAllHooks`.

Paths differ per platform, so `mdm/copilot/policy-hooks.json` never calls the
collector directly on Unix. It calls the wrapper
`mdm/copilot/trustguard-policy-hook.sh`, installed at
`/usr/local/bin/trustguard-policy-hook` on both macOS and Linux, which resolves
the collector at runtime:

| Platform | Collector | Managed config |
|---|---|---|
| macOS | `/Library/Application Support/TrustGuard/bin/trustguard-copilot` | `/Library/Application Support/TrustGuard/copilot.json` |
| Linux | `/opt/trustguard/bin/trustguard-copilot` or `/usr/local/bin/trustguard-copilot` | `/etc/trustguard/copilot.json` |
| Windows | `%ProgramData%\TrustGuard\bin\trustguard-copilot.exe` | `%ProgramData%\TrustGuard\copilot.json` |

Set `TRUSTGUARD_COPILOT_BIN` to override the lookup for a non-standard image.

Because Copilot treats a non-zero `preToolUse` exit as a deny, the wrapper
distinguishes two failures on purpose: if the collector is **not installed** the
event is allowed, so a machine mid-provisioning is not bricked; if the collector
**is installed and fails**, the event is enforced (`deny` for `preToolUse`,
untrusted context for `postToolUse`). The Windows commands apply the same rule
with a `Test-Path` guard.

`make policy-hook-test` covers both branches.

On devices with the TrustSensor endpoint agent, the collector evaluates
through the agent's broker and the key is a fallback only; a fleet where every
device runs the agent can ship `{"broker": "auto", "fail_mode": "closed"}`
without a key (README, "With the TrustSensor endpoint agent"). Without a key,
a device whose agent does not serve Copilot applies `fail_mode`, as an
install without a key always has.

## VS Code Agent mode

Install the TrustGuard plugin from the organization marketplace. Agent hooks
are currently a VS Code preview feature. Ensure the enterprise policy permits
hooks and controls marketplace sources.

## Cloud coding agent

Cloud jobs do not receive local MDM policy, user hooks, or installed plugins.
To cover them:

1. Commit a Copilot hook file under `.github/hooks/`.
2. Make the collector binary available in the job image, or use an HTTP hook
   endpoint that accepts Copilot's event payload.
3. Add the TrustGuard host to the cloud-agent firewall allowlist.
4. Provide credentials through the approved GitHub environment mechanism.

`preToolUse` fires in cloud jobs, but `ask` is treated as `deny` because no user
is present. `userPromptSubmitted` command-hook output is ignored. Prompt
redaction uses `userPromptTransformed` (below). Cloud jobs do not load this
plugin, so they stay audit-only unless a repository hook implements that event.

## Prompt redaction

The marketplace plugin registers `userPromptTransformed` and does not register
`userPromptSubmitted`. A prompt then produces one TrustGuard event, and a block
replaces the model-facing text before the model sees it. Limits, including
versions before Copilot CLI 1.0.115 and VS Code 1.147, are in the root README.

MDM policy hooks are unchanged. `mdm/copilot/policy-hooks.json` still audits
`userPromptSubmitted` only. Whether Copilot honors `userPromptTransformed` from
`/etc/github-copilot/policy.d/` (or the Windows policy directory) is unverified:
loading that directory needs administrator rights, and this change does not
claim that it works. The policy file therefore does not redact prompts. A
machine that loads both the policy hook and the plugin records two prompt
events (the policy audit, then the plugin redact). Deploy one of those prompt
paths when a single event matters.

If the collector process fails, the policy wrapper still answers `{}` for
`userPromptSubmitted`, because Copilot discards that event's output. Do not
point the policy file at `userPromptTransformed` until that failure path is
tested; a crash there would also answer `{}` and would let the original prompt
through.

## Coverage limits

- Agent prompts: the plugin redacts a blocked prompt via `userPromptTransformed`
  before the model call. Policy hooks remain audit-only on `userPromptSubmitted`.
- Agent tool calls: covered by `preToolUse` and `postToolUse`.
- Inline completions / ghost text: not exposed to hooks.
- Tool output can only be marked as untrusted after execution; `postToolUse`
  cannot undo the call.
