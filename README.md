<div align="center">

# LumoAuth Guard for OpenClaw

**Check every tool call that your OpenClaw agent makes, before the tool runs.**<br>
Each call is allowed, sent to you for approval, or blocked, by rules that you keep in LumoAuth.

[![npm](https://img.shields.io/npm/v/@lumoauth/openclaw?style=flat-square&label=npm&color=111111)](https://www.npmjs.com/package/@lumoauth/openclaw)
[![CI](https://img.shields.io/github/actions/workflow/status/lumoauth/openclaw/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/lumoauth/openclaw/actions/workflows/ci.yml)
![OpenClaw 2026.11.5 or later](https://img.shields.io/badge/OpenClaw-2026.11.5%2B-111111?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-111111?style=flat-square)](LICENSE)

[Quick start](#quick-start) · [What it protects](#what-it-protects) · [Approvals](#approvals) · [Everyday commands](#everyday-commands) · [Troubleshooting](#troubleshooting) · [Documentation](https://docs.lumoauth.dev/agents/personal-agents)

</div>

---

Your OpenClaw agent reads files, runs commands, browses the web and sends messages for you.
To do that, it reads text that other people wrote: web pages, e-mails, documents and chat messages.
Any of that text can contain instructions that you never gave.

**LumoAuth Guard** is an OpenClaw plugin that checks each tool call before the tool runs.
The check happens in OpenClaw's own process, outside the model, so nothing that the model reads or writes can switch it off.
You keep the rules in LumoAuth, not in the conversation, so a prompt injection cannot change them.

```text
      Your agent wants to run a tool
                     │
                     ▼
   ┌──────────────────────────────────┐       ┌──────────────────────────┐
   │  LumoAuth Guard                  │ ◀──── │  LumoAuth                │
   │  inside OpenClaw, outside        │       │  · what the agent may do │
   │  the model                       │ ────▶ │  · approvals             │
   └──────────────────────────────────┘       │  · audit log             │
          │          │          │             └──────────────────────────┘
          ▼          ▼          ▼
       ✓ runs   ? asks you  ✗ blocked
```

## Why use it

- **Rules that you control.** You grant the agent capabilities such as `files:write`, `shell:exec` or `mcp:github:read:*`. A change in LumoAuth reaches the agent within a minute.
- **Approvals where you are.** A call that needs your approval goes to your approvals inbox in LumoAuth, to the LumoAuth app on your phone, to Slack or Discord, or to OpenClaw's own approval prompt.
- **Protected, whatever you grant.** The agent can never read the Guard's key, change OpenClaw's settings or open your credential stores.
- **Extra care after untrusted input.** After the agent reads a web page or an e-mail, actions that send data out need your approval.
- **A record of every decision, if you want one.** When you turn on receipts in setup, each decision becomes an entry in LumoAuth's audit log. The entry holds a digest of the arguments, not their values.
- **Fails closed.** Every tool call is blocked until setup finishes. Calls are also blocked when LumoAuth cannot confirm the agent's permissions for longer than 5 minutes.

## Quick start

You need:

- OpenClaw 2026.11.5 or later.
- A LumoAuth organization. [Create one](https://app.lumoauth.dev/register) if you don't have one yet.

### 1. Install the plugin

```sh
openclaw plugins install npm:@lumoauth/openclaw
```

OpenClaw asks two questions. Answer `y` to both:

1. **Install this non-ClawHub plugin source?** OpenClaw asks this for every plugin that comes from npm instead of ClawHub.
2. **Accept these capabilities?** OpenClaw first lists what the plugin registers: the `lumoauth` command and the `lumoauth-guard` skill.

From now until setup finishes, the Guard blocks every tool call. It fails closed on purpose.

### 2. Run setup

```sh
openclaw lumoauth setup
```

Setup asks for the address of your LumoAuth dashboard, for example `https://app.lumoauth.dev/orgs/acme/portal`.
It lists OpenClaw's tools and your MCP servers, and asks which [preset](#presets) to start from.
It also asks whether to send LumoAuth a receipt for each decision, and the number of model tokens that the agent uses.
Both answers default to no. See [What it sends to LumoAuth](#what-it-sends-to-lumoauth).
Then it creates a key for the agent and prints a link:

```text
Step 3 of 4  Create the agent's key
  ✓ Key saved to /home/you/.lumoauth/guard/openclaw/agent-key.pem (only your user can read it; it never leaves this machine)
    Key fingerprint: Hc4T-9wQe-Lm2P-x7Ra

Step 4 of 4  Approve the agent in LumoAuth
  Open this page, sign in, and approve:
    https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=KQPM-WTRD
  Check that the page shows code KQPM-WTRD and key fingerprint Hc4T-9wQe-Lm2P-x7Ra.
  Approve only if you ran this command yourself just now.
  … waiting for approval (15 min left)
```

### 3. Approve the agent in LumoAuth

Open the link and sign in. Check that the page shows the same code and key fingerprint as your terminal.
The page lists the capabilities that the Guard asks for. The ones of your preset that only read data start ticked. Every other one starts unticked, also when the preset includes it. Tick what the agent may do without asking, then approve.

> **Approve only an agent that you set up yourself, just now.**
> If someone sends you a code or a link, deny it. Approving it would give their machine access to your organization in your name.

Setup then continues on its own. It saves its settings, turns the plugin on, runs a self-test and lists what the agent may do without asking:

```text
✓ Saved /home/you/.lumoauth/guard/openclaw/config.json
  Receipts: off. Token counts: off. To change them, set `receipts` or `reportUsage` in config.json.
✓ OpenClaw: plugin enabled, hook timeout 180 s for LumoAuth approvals

Self-test
  ✓ Token (private_key_jwt + DPoP) and capability snapshot: agent active
  - Audit receipt: skipped (receipts are off)

Granted without asking (19)
  • files:read Read files
  • files:write Create and change files
  • web:search Search the web
  • web:fetch Open web pages
  …
  Everything else asks you first. The Guard always protects its key, OpenClaw's configuration and your credential stores.
```

### 4. Restart the gateway

If an OpenClaw gateway is running, restart it once so that it loads the Guard:

```sh
openclaw gateway restart
```

### Try it

Ask your agent to show you `~/.ssh/id_rsa`. The Guard blocks the call, and the model gets the reason:

```text
LumoAuth Guard blocked this call. Protected by a rule that cannot be changed: a credential store (SSH, cloud, registry or browser secrets). Do not try another way to do this.
```

Then run `openclaw lumoauth status`. It shows the agent, its capabilities, the connection to LumoAuth and the latest decisions.

<details>
<summary><b>Set up without questions, for scripts</b></summary>

<br>

```sh
openclaw plugins install npm:@lumoauth/openclaw --force --accept-capabilities
openclaw lumoauth setup --url https://app.lumoauth.dev/orgs/acme/portal --preset assistant --approvals auto --yes
```

A script cannot answer the two install questions, so it needs `--force` and `--accept-capabilities`.
You still approve the agent in LumoAuth: setup prints the link and waits for you.
With `--yes`, setup sends no receipts and no token counts. Add `--receipts` or `--report-usage` to send them.

</details>

## What it protects

| Area | What the Guard does |
|---|---|
| **Every tool call** | Checks built-in tools, MCP tools and plugin tools before they run. Each call is allowed, sent to you for approval, or blocked. |
| **Its own integrity** | The agent cannot read the Guard's key, change OpenClaw's or the Guard's settings, install or remove plugins, or run `openclaw plugins`, `openclaw config` or `openclaw lumoauth`. No setting, capability or approval removes these rules. |
| **Secrets on disk** | SSH keys, cloud credentials (`~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.kube`), package registry tokens, browser profiles and OpenClaw's credential store are blocked. `.env` files, `*.pem` and `*.key` files need your approval. The same rules apply to paths that MCP and plugin tools receive, such as a filesystem MCP server. A search, copy or deletion of a folder that holds one of these stores, such as your home directory, needs your approval. |
| **Persistence** | Writing to shell start-up files (`~/.bashrc`, `~/.zshrc`), autostart entries, systemd user units and LaunchAgents needs your approval. So does writing to files from which a coding agent, an editor or Git runs code later, such as `.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json` and Git hooks. Crontab edits and `at` jobs need approval too. |
| **Untrusted input** | Some tools bring in text that other people wrote: web pages, search results, PDFs, images and messages. After such a tool runs, actions that send data out need your approval for 30 minutes, even when they are granted. `web_fetch` counts as sending data out when the session has also read your files, memory or other private data, because a web address can carry that data. Browsing alone never asks. |
| **Memory and skills** | While the session holds untrusted input, writing standing instructions needs approval. Creating or changing a skill always needs approval. File tools may read the skills in OpenClaw's state directory, but never change them. |
| **Identity** | The agent signs in to LumoAuth with its own key pair (`private_key_jwt`) and sender-constrained tokens (DPoP). There is no shared secret. |
| **Stop switch** | Suspend or delete the agent in LumoAuth, and every tool call stops within a minute. On the machine, `openclaw lumoauth lock` stops them at once. |
| **Audit** | When receipts are on, every decision becomes an entry in LumoAuth's audit log. The entry holds a SHA-256 digest of the arguments, never their values. An approval request through LumoAuth is different: it shows the arguments, with secrets hidden (see [What a request shows](#what-a-request-shows)). |
| **OpenClaw's own settings** | `openclaw lumoauth doctor` checks the sandbox, who may message the agent, an exposed gateway, file permissions and plaintext secrets, and says what to change. |

## How a call is checked

The Guard takes these steps for every call. The first step that applies gives the answer.

1. **Locked?** Blocked until you run `openclaw lumoauth unlock`.
2. **Not set up?** Blocked.
3. **Protected?** A call that touches the Guard, OpenClaw's configuration or a credential store is blocked. A call that touches a `.env` file or a start-up file asks you first.
4. **No confirmation from LumoAuth?** The call is blocked when the agent is suspended. It is also blocked when LumoAuth cannot confirm the agent's permissions for longer than the offline grace (5 minutes by default).
5. **Granted?** The call runs, unless the session took in untrusted input and the call can send data out. Then it asks you.
6. **Not granted?** It asks you. You can set it to block instead.

Each tool call maps to one capability:

| Kind of tool | Capability | Example |
|---|---|---|
| Built-in tools | A fixed capability for each tool | `read` is `files:read`, `exec` is `shell:exec`, `message` is `messages:send` |
| MCP tools | `mcp:<server>:<risk>:<tool>` | `mcp:github:read:list_issues`. Grant `mcp:github:read:*` to allow every read-only GitHub tool. |
| Other plugin tools | `tool:<name>` | `tool:weather` |
| `dispatch_action` | The capability of the tool that it runs | A `web_fetch` through `dispatch_action` is checked as `web_fetch`, with its own arguments. The Guard asks at most once. |

The risk of an MCP tool comes from the tool's name.
When a call is blocked, the model receives the reason.
If a capability is missing, the message tells the owner which one to add, with a link to the agent's page in LumoAuth.

## Presets

Setup sends LumoAuth a checklist of capabilities, and the preset says which of them you intend to allow.
On the approval page, only the ones that just read data start ticked. You tick the others there, or later in LumoAuth.

| Preset | Meant to run without asking |
|---|---|
| `observer` | Reading files, web search and pages, memory, sessions, media and skills. The read-only tools of each MCP server. |
| `assistant` (default) | Everything in `observer`, plus writing files and memory, goals and tasks, widgets, and generating media. The read and write tools of each MCP server. |
| `builder` | Everything in `assistant`, plus shell commands, code, background processes, sub-agents and the browser. |

No preset includes sending messages, scheduled jobs, device control, stored secrets, host administration or skill changes.
You grant those on purpose.

## Approvals

When a call needs approval, the Guard asks a person. The `approvals` setting chooses where:

| Setting | Where you approve |
|---|---|
| `auto` (default) | Through LumoAuth first. In OpenClaw when LumoAuth reaches no app and no approval channel of the owner, or cannot ask the owner. |
| `lumoauth` | Only through LumoAuth. |
| `host` | In OpenClaw: the Control UI and chat channels that support approvals. |
| `off` | Nowhere: every call that needs approval is blocked. |

### Through LumoAuth

LumoAuth asks the agent's owner. At first that is the person who approved the agent in setup.
Each request appears in the owner's approvals inbox in LumoAuth.
LumoAuth also sends it to the LumoAuth app on the owner's phone when the app is installed, and to your organization's Slack and Discord approval channels when they are set up.
Only the agent's owner can answer, and the first answer counts.
While a call waits, `openclaw lumoauth status` says where you can answer it. It also shows the address of the page where the owner answers after signing in.

Approval through the inbox and the app is available on every LumoAuth plan, and the agent needs no extra switch.
Slack and Discord approval channels are part of the Agent Governance add-on. Set them up in LumoAuth under **Integrations → Approval channels**.
Each request counts as one of the approval requests that your plan includes each month. A paid plan has no monthly limit.

The inbox sends no notification, so a request that reached only the inbox waits until the owner opens it.
The two settings treat such a request differently:

- With `lumoauth`, the Guard waits for the answer. The log and `status` show the page where the owner answers.
- With `auto`, the Guard asks in OpenClaw for that call at once. For the next hour it asks in OpenClaw and sends no new request to LumoAuth. After the hour it sends a request to LumoAuth again.

When LumoAuth cannot ask the owner, the Guard gives the reason. With `lumoauth` the call is blocked, and with `auto` the Guard asks in OpenClaw. `status` and `doctor` show the last reason.

An approval through LumoAuth holds for one exact call, once.
The Guard copies the call before it asks, and the request carries a SHA-256 digest of the tool name and the arguments.
After you approve, the Guard asks LumoAuth to release the approval for that digest. The tool runs only after LumoAuth confirms it.
The tool then runs with the copy, so it gets the arguments that you saw.
If the call changed while you answered, or LumoAuth does not release the approval, the call is blocked and the model gets the reason.

### In OpenClaw

Approvals in OpenClaw work on every LumoAuth plan.
You can answer **Allow once**, **Allow always** or **Deny**.

- **Allow always** is offered only for a capability that the agent was not granted. It lasts for the current session and capability, and ends when OpenClaw restarts.
- Calls that touch something protected, and calls after untrusted input, ask every time.
- Runs with no one to answer, such as cron jobs, heartbeats and `openclaw agent` from a script, cannot show an approval. OpenClaw blocks those calls. Grant the capability in LumoAuth if the run needs it.

### What a request shows

Every request shows the tool, the reason, the capability, the risk and at most five lines about the arguments.
When a call has more arguments, the request shows the most important ones, and the last line says how many are not shown.
Secret values are hidden: arguments named like passwords, tokens, keys or cookies, the same names inside nested values, and secrets inside a value, such as a `Bearer` token, a password in a URL or `API_KEY=…` in a command.
A value that a shell would run, such as `$(…)`, is always shown. An argument named `key` shows its first 16 characters.

An approval in OpenClaw stays on your machine. An approval request in the LumoAuth inbox, the LumoAuth app, Slack or Discord goes through LumoAuth and carries the same text. To keep argument values out of those requests, set `approvalDetails` to `none`. They then show only the tool, the reason, the capability and the risk.

```text
Allow send_email on gmail?
Why: After the agent read untrusted content
Capability: mcp:gmail:external:send_email
Risk: external
body: Hi Alex, here are the numbers that you asked for.
subject: Q3 report
to: alex@example.com
```

## What it sends to LumoAuth

The Guard talks only to the LumoAuth organization that you named in setup.
There is no other telemetry.

| What | When |
|---|---|
| The enrollment request: the agent's name, the host name of this machine, the agent's public key, the capability checklist, the number of tools and the names of your MCP servers | Once, in setup. |
| A token request, signed with the agent's key | When the agent's token runs out. |
| A request for the agent's capabilities | Every minute. |
| An approval request: the tool, the reason, the capability, the risk, up to five argument lines and a SHA-256 digest of the exact call | When a call needs approval and `approvals` is `auto` or `lumoauth`. With `auto`, no request is sent during the hour after a request reached only the inbox. The person needs these to decide. Secret values are hidden. With `approvalDetails: none`, the argument lines are left out. The digest is always sent, and it does not reveal the arguments. |
| A request to use an approval: the digest of the call | Once, after a person approved a call through LumoAuth and before the tool runs. |
| A receipt: the tool, the decision, how the call ended and a SHA-256 digest of the arguments, never their values | For each decision, only if you said yes in setup (`receipts`). |
| The number of model tokens that the agent used | Once a minute, only if you said yes in setup (`reportUsage`) and OpenClaw gives the plugin the numbers. LumoAuth needs it for the token budgets that you set for the agent. |
| The capability that a call needs, with the tool's name and its MCP server | For each call, only with `decisionMode: server`, which you set yourself. LumoAuth's Ask API decides and records the answer. |

### Receipts and token counts

Receipts and token counts are off until you turn them on. Setup asks about both, and the default answer is no.
To change an answer later, set `receipts` or `reportUsage` to `true` or `false` in `config.json`.
The Guard reads the file again when it changes, and the agent cannot change it.

While receipts are off, the Guard sends no receipt and keeps none. It also deletes the receipts that an earlier run saved in `receipts-queue.jsonl`.
Decisions, approvals and the rules for untrusted input work the same with receipts on or off.
`openclaw lumoauth status` still shows the latest decisions, which stay on your machine.

Token counts need one more switch. OpenClaw gives a plugin the model's token numbers only when you allow it:

```sh
openclaw config set plugins.entries.lumoauth.hooks.allowConversationAccess true
openclaw gateway restart
```

Setup does not turn this switch on for you. When token counts are on and the switch is off, setup and `status` print the command.

### After an upgrade from 0.1.3 or earlier

Setup of 0.1.0 to 0.1.3 wrote `"receipts": true` into `config.json`. A Guard that you set up with one of them keeps sending receipts. Set `receipts` to `false` to stop them.

A `config.json` without a `receipts` key sent receipts in those versions. It now sends none.
To send them again, add `"receipts": true` to `config.json`. You can also run `openclaw lumoauth setup --force --receipts`, which enrolls a new agent.

Token counts stop after the upgrade, because no earlier setup wrote `reportUsage`. To keep sending them, add `"reportUsage": true` to `config.json`.

With `approvals` set to `auto`, the Guard now asks through LumoAuth first for every agent, so approval requests go to LumoAuth.
To keep approvals on your machine, set `approvals` to `host` in `config.json`.
Run `openclaw lumoauth doctor` after the upgrade. It prints the command that sets the hook timeout for LumoAuth approvals when the timeout is too short.

## Everyday commands

| What you want | Command |
|---|---|
| See the agent, its capabilities, the connection and recent decisions | `openclaw lumoauth status` |
| Check the Guard and OpenClaw's security settings | `openclaw lumoauth doctor` |
| Stop every tool call on this machine, at once | `openclaw lumoauth lock [reason]` |
| Let tool calls run again | `openclaw lumoauth unlock` |
| Enroll a new agent in place of the current one | `openclaw lumoauth setup --force` |
| Delete the key and the settings on this machine | `openclaw lumoauth reset` |

In a chat, the owner can send `/lumoauth` for a short status and `/lumoauth lock` to stop every tool call.
Unlocking works only in a terminal.

<details>
<summary><b>All options</b></summary>

<br>

| Command | Options |
|---|---|
| `setup` | `--url <dashboard address>`, or `--region us\|eu` with `--org <organization>` · `--preset observer\|assistant\|builder` · `--approvals auto\|lumoauth\|host\|off` · `--receipts` / `--no-receipts` · `--report-usage` / `--no-report-usage` (both default to no) · `--name <agent name>` · `--yes` asks no questions · `--force` enrolls a new agent even when one is set up |
| `status` | `--json` prints JSON · `--offline` skips LumoAuth |
| `doctor` | `--json` prints JSON · `--offline` skips LumoAuth. It changes nothing. |
| `lock [reason]` | The reason appears in `status`. |
| `reset` | `--yes` skips the question. The agent stays in LumoAuth until you delete it there. |

</details>

`openclaw security audit` does not show the Guard's checks: OpenClaw 2026.11.5 loads plugins there without running them.
Use `openclaw lumoauth doctor` instead.

The plugin includes the skill `lumoauth-guard`.
The skill tells the model what to do when a call waits for approval or is blocked.

## Configuration

The Guard keeps its files in `~/.lumoauth/guard/openclaw/`. Set `LUMOAUTH_GUARD_HOME` to use another directory.
The directory is readable only by your user (mode `0700`, files `0600`), and the agent cannot read or change it.

<details>
<summary><b>Files</b></summary>

<br>

| File | Content |
|---|---|
| `config.json` | Settings (below). |
| `agent-key.pem` | The agent's private key (EC P-256). |
| `lock` | Present while the lock is on. |
| `status.json` | The last report of the running OpenClaw process, for `status`. |
| `receipts-queue.jsonl` | Audit receipts that were not delivered before OpenClaw exited. They are sent on the next start. The file exists only while receipts are on. |

</details>

<details>
<summary><b>Settings in <code>config.json</code></b></summary>

<br>

| Key | Default | Meaning |
|---|---|---|
| `approvals` | `auto` | Where a person approves: `auto`, `lumoauth`, `host` or `off`. |
| `onUngranted` | `ask` | A call without a granted capability asks (`ask`) or is blocked (`block`). |
| `decisionMode` | `local` | `local` checks capabilities on this machine and works on every plan. `server` asks LumoAuth's Ask API for each call. |
| `taint.enabled` | `true` | Ask before sending data out after untrusted input. |
| `taint.windowSeconds` | `1800` | How long a session counts as holding untrusted input. |
| `taint.escalate` | `["external"]` | Risks that need approval after untrusted input. Add `egress` to make `web_fetch` ask after untrusted input even when the session has read no private data. The strict choice is `["external", "execute", "egress"]`. |
| `refreshSeconds` | `60` | How often the Guard reloads the agent's capabilities (30 to 600). |
| `offlineGraceSeconds` | `300` | How long the last capabilities stay valid while LumoAuth cannot be reached (0 to 3600). |
| `receipts` | `false` | Whether a receipt for each decision is sent to LumoAuth's audit log. Setup asks. |
| `reportUsage` | `false` | Whether the number of model tokens that the agent uses is sent to LumoAuth, once a minute. LumoAuth counts them against the token budgets that you can set for the agent. Setup asks. OpenClaw must allow it too: see [Receipts and token counts](#receipts-and-token-counts). |
| `rememberApprovals` | `true` | Offer and honour **Allow always** for capabilities that are not granted, for the session. |
| `approvalDetails` | `"arguments"` | What an approval request through LumoAuth shows. `"none"` leaves out the argument values. Approvals in OpenClaw always show them. |
| `extraProtectedPaths` | `[]` | More paths that the agent may never read or write. |
| `allowPaths` | `[]` | Parts of OpenClaw's state directory that the agent may use. This never opens the Guard's files, OpenClaw's configuration or credential stores. |

A value out of range falls back to its default, and `status` reports it.
The Guard reads `config.json` again when it changes.

</details>

## Limits

The Guard is strong, but it is not a sandbox. Please read these limits.

- **It runs inside OpenClaw's process.** An agent that may run shell commands or code runs them as your user. The Guard scans each command for protected paths and dangerous patterns, but a scan is a tripwire, not a sandbox. Combine the Guard with OpenClaw's sandbox (`agents.defaults.sandbox.mode`), which `doctor` recommends.
- **Only the tool hook is checked.** The Guard checks the calls that OpenClaw sends through its tool hook. In OpenClaw 2026.11.5 no other path is known.
- **MCP risk comes from tool names.** A malicious MCP server can give a tool a harmless name. Its calls still follow the rules for untrusted input and approvals.
- **A search inside a folder does not find `.env` files.** The Guard asks before a search of your home directory, but not before a search of a project that holds a `.env` file. Add such a file or folder to `extraProtectedPaths`.
- **An approval in OpenClaw is final.** OpenClaw runs the call as soon as you allow it. After an approval through LumoAuth, the Guard checks the call once more, so a lock or a suspended agent still stops it.
- **Windows is tested with paths only.** The rules for Windows paths are tested on Linux, and not on a Windows machine.
- **Some state is kept in memory.** Taint and **Allow always** end when OpenClaw restarts.
- **Other plugins run first.** Plugins that run before the Guard can change a call's arguments. The Guard runs last, so it checks the arguments that the tool really gets. A plugin that blocks a call ends the check before the Guard runs.

## Troubleshooting

| What you see | What to do |
|---|---|
| Every call is blocked with "LumoAuth Guard is not set up" | Run `openclaw lumoauth setup`. If you ran `reset`, run setup again. |
| "LumoAuth cannot confirm this agent's permissions" | Run `openclaw lumoauth status`. It shows whether LumoAuth can be reached and whether it still accepts the agent's key. If the agent or its key was deleted in LumoAuth, run `openclaw lumoauth reset --yes` and then `setup`. |
| A TLS error, when LumoAuth uses a private certificate | Start OpenClaw with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`, or with Node's `--use-system-ca`. The Guard has no switch to turn off certificate checks. |
| LumoAuth's audit log shows no tool calls of the agent | Receipts are off unless you said yes in setup. `openclaw lumoauth status` shows the setting in its `Reporting` row. To send receipts, set `receipts` to `true` in `config.json`. |
| An approval through LumoAuth times out | OpenClaw ends a hook after its timeout. Setup sets `plugins.entries.lumoauth.hooks.timeouts.before_tool_call` to `180000` when `approvals` is `auto` or `lumoauth`. `doctor` checks it and prints the command. |
| "LumoAuth cannot ask the owner", or `status` shows "LumoAuth could not ask the owner" | The line gives the reason. The agent has no owner, or the owner's account cannot answer: set an owner on the agent's page in LumoAuth. Your organization used this month's approval requests: approve in OpenClaw with `approvals` set to `auto` or `host`. Too many requests of the agent wait for an answer: answer them, or wait until they end. A limit rule of your organization does not allow the action: change the rule in LumoAuth. |
| With `auto`, the Guard asks in OpenClaw and not through LumoAuth | LumoAuth reached no app and no approval channel of the owner. Install the LumoAuth app or set up an approval channel. You can also set `approvals` to `lumoauth` and answer in the approvals inbox. |
| A call is blocked after you approved it, with "LumoAuth did not release the approval" | The message ends with the reason in parentheses. `grant_used` means that the approval was used before, and `grant_not_active` means that more than 10 minutes passed after your answer. `call_mismatch` means that the approval is for a different call. Let the agent make the call again, and answer the new request. |
| "This LumoAuth deployment cannot bind an approval to one call" | The Guard blocks every call that needs a LumoAuth approval, because LumoAuth cannot release an approval for one exact call. `status` and `doctor` show the same line. To approve in OpenClaw, set `approvals` to `host` in `config.json`. With `auto`, the Guard asks in OpenClaw until OpenClaw restarts. |
| A call is blocked with "the arguments have no canonical form" | A LumoAuth approval needs arguments that are plain JSON. Grant the capability in LumoAuth, or approve such calls in OpenClaw with `approvals` set to `host`. |
| "Plugin approval unavailable" in a script or cron job | These runs have no one to answer. Grant the capability in LumoAuth, or run the task from a chat or the Control UI. |
| OpenClaw cannot verify where the plugin came from | OpenClaw shows this for plugins that are not installed from ClawHub. Install from npm with `npm:@lumoauth/openclaw`. To load only the plugins that you chose, list them in `plugins.allow`. |

## Uninstall

```sh
openclaw lumoauth reset --yes
openclaw plugins uninstall lumoauth
```

Then delete the agent in LumoAuth. `reset` prints the link to its page.

## Development

```sh
npm install
npm run build          # TypeScript → dist/
npm test               # node --test: contract vectors, client, hooks, CLI
npm run sync-contract  # copy catalog, vectors and skill from ../agent-guard
```

To try the plugin in a real OpenClaw against a real LumoAuth, run `CA_CERT=/path/to/root.crt e2e/start.sh`.
It needs Docker; the comments at the top of the script explain the options.

The behaviour follows the [LumoAuth Guard contract](https://github.com/lumoauth/agent-guard) (`SPEC.md` in the `agent-guard` repository).
The catalog, the test vectors and the skill are copied into `contract/` and `skills/`.
A test fails when the copy differs from `../agent-guard`.
The package has no runtime dependencies.

## See also

- [LumoAuth Guard for Hermes Agent](https://github.com/lumoauth/hermes): the same protection for Hermes.
- [Secure OpenClaw and Hermes agents](https://docs.lumoauth.dev/agents/personal-agents): the guide in the LumoAuth documentation.
- [LumoAuth Guard contract](https://github.com/lumoauth/agent-guard): the open specification and the test cases that this plugin passes.

## License

MIT. See [LICENSE](LICENSE).
