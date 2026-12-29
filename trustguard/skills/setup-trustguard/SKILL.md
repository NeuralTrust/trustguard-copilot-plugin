---
name: setup-trustguard
description: Verify and configure TrustGuard lifecycle hooks for GitHub Copilot CLI and VS Code Agent mode.
---

# Set up TrustGuard for GitHub Copilot

1. Verify `trustguard-copilot version` succeeds.
2. Verify `~/.trustguard/copilot.json` exists for local installs, or that the
   enterprise file exists at the platform TrustGuard support path. Where the
   TrustSensor endpoint agent serves Copilot, the hook evaluates through it
   and needs no key: ask IT before adding one.
3. Confirm the plugin is enabled and `hooks.json` registers
   `userPromptTransformed`, `preToolUse`, `postToolUse`, and
   `postToolUseFailure`.
   It must not also register `userPromptSubmitted`, or every prompt is stored
   twice. Prompt redaction needs Copilot CLI >= 1.0.115 or VS Code >= 1.147;
   earlier versions are untested. In VS Code, set
   `chat.requestQueuing.defaultAction` to `queue` so a message sent while the
   agent is busy is queued instead of steering around the hook.
4. Trigger a harmless prompt and tool call, then confirm both evaluations in
   TrustGuard with `attributes.source.application=copilot-plugin`.
   The prompt row is the `userPromptTransformed` event. A blocked prompt is
   replaced, before the model sees it, with
   `[Message blocked by your organization's security policy: <reason>]`, or the
   same notice without a reason when TrustGuard gives none. The turn still runs,
   and the original text remains in local session history. The notice stays in
   the conversation, so a later turn may echo it.
   A blocked tool call shows `TrustGuard blocked this action: <reason>`, and an
   approval shows `TrustGuard needs your approval: <reason>`.
5. Never print or copy the collector API key.

For enterprise Copilot CLI deployments, verify the administrator policy hook
file exists under `/etc/github-copilot/policy.d/` on macOS/Linux or
`C:\ProgramData\GitHub\Copilot\policy.d\` on Windows.

Cloud coding-agent jobs require repository hooks and a firewall rule for the
TrustGuard host; local MDM files are not available there.
