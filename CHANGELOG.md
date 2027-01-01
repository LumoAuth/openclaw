# Changelog

## Unreleased

- **Documentation:** Slack and Discord approval channels are part of every LumoAuth plan. The README and the
  release notes say so. The plugin's code did not change.

## 1.0.0 — 2026-12-26

- **Security:** protected files are recognised in more forms of a path. The Guard now checks each path in every
  form in which OpenClaw or a program can open it. This covers links, `file:` addresses, `~name`, a leading `@`,
  the links in `/proc`, wildcards and Windows paths. It also reads the names inside nested arguments. Update the
  plugin to get these rules.
- **Security:** a relative path now counts from the folder that the session works in, and from the workspace.
  Before, only the workspace counted. In a session in a managed worktree, the agent can now work with the files of
  that worktree.
- **Security:** more arguments are checked as paths. These are the files that `message`, `pdf`, `view_image` and
  the image, music and video tools read, and the folder in which `sessions_create`, `sessions_spawn` or
  `suggest_task` starts a session. `apply_patch` also recognises a file header with blanks before it.
- **Security:** a call with more arguments or a longer command than the Guard can read now asks you. Before, the
  Guard did not check the rest.
- **Security:** commands that are given as a list of words, or as a command with separate arguments, follow the
  same rules as a command in one text.
- **Security:** after an approval through LumoAuth, the Guard checks the call once more before it runs. A lock, a
  suspended agent or a rule that applies only now stops the call, and the approval is not used.
- **Changed:** a search, copy, move or deletion of a folder that holds a credential store asks first. Examples are
  your home directory and `/`. Searches inside a project or the workspace do not ask.
- **Changed:** writing to files from which a coding agent, an editor or Git runs code later asks first. Examples
  are `.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json` and `.git/hooks`. A shell command that names one
  of them asks too.
- **Changed:** reading the environment or the open files of a process in `/proc` asks first, with file tools too.
- **Changed:** an approval request says how many arguments it does not show, and shows first who gets something,
  how much and where. It never hides a value that a shell would run. `author`, `keywords` and an argument named
  `key` are no longer hidden. Of a long `key` value the first 16 characters are shown.
- **Changed:** approvals through LumoAuth work on every plan, and the agent needs no extra switch in LumoAuth.
  The Guard no longer names a user in the request (`on_behalf_of` is not sent), so LumoAuth asks the agent's
  owner. `approvals: lumoauth` always asks through LumoAuth. `approvals: auto` asks through LumoAuth first, and in
  OpenClaw when LumoAuth is not available for the call. Setup no longer asks LumoAuth to let the agent act on
  behalf of its owner.
- **Changed:** where a request goes. It always appears in the owner's approvals inbox in LumoAuth. LumoAuth also
  sends it to the LumoAuth app when the owner has it, and to Slack or Discord when an approval channel is set up.
  Approval channels are part of every LumoAuth plan. While a call waits, the log, `status` and `/lumoauth`
  show the address of the page where the owner answers after signing in.
- **Changed:** the inbox sends no notification. With `approvals: lumoauth`, the Guard waits for the answer in
  the inbox. With `approvals: auto`, the Guard asks in OpenClaw for that call at once when the request reached
  only the inbox. For the next hour it asks in OpenClaw and sends no new request to LumoAuth. After the hour it
  sends a request to LumoAuth again.
- **Changed:** when LumoAuth does not take a request, the Guard gives the reason in plain words. There are five
  reasons. The agent has no owner. The owner's account cannot answer. Your organization used this month's
  approval requests. Too many requests of the agent are open. A limit rule of your organization does not allow
  the action. With `approvals: lumoauth` the call is blocked and the message holds the reason. With `auto` the
  Guard asks in OpenClaw. The log, `status`, `/lumoauth` and `doctor` show the last reason.
- **Changed:** each approval request through LumoAuth counts as one of the approval requests that your plan
  includes each month. When your organization used them, approvals in OpenClaw still work.
- **Changed, after an upgrade:** with `approvals: auto`, the Guard now sends an approval request to LumoAuth for
  every agent, so the request's text leaves your machine. To keep approvals in OpenClaw, set `approvals` to `host`
  in `config.json`. Run `openclaw lumoauth doctor` once: it prints the command for the hook timeout when the
  timeout is too short for a LumoAuth approval.
- **Changed:** `doctor` no longer reports that delegation is off. It says where approvals are asked and shows the
  last reason why LumoAuth could not ask the owner.
- **Security:** an approval through LumoAuth now holds for one exact call, once. Before the Guard asks, it makes a
  private copy of the call. The request carries a SHA-256 digest of the tool name and the arguments
  (`authorization_details.call_sha256`). After you approve, the Guard asks LumoAuth to release the approval for
  that digest, and the tool runs only after LumoAuth confirms it. The tool runs with the private copy, so it gets
  the arguments that you saw. Approvals in OpenClaw work as before.
- **Changed:** a call that you approved through LumoAuth is blocked when LumoAuth does not release the approval.
  The message to the model and the log line name the reason. `grant_used` means that the approval was used
  before. `grant_not_active` means that more than 10 minutes passed after your answer. The call is also blocked
  when LumoAuth cannot be reached at that moment. For such a call the Guard does not ask in OpenClaw instead,
  also with `approvals: auto`. When the arguments changed while you answered, the message is "The call is not
  the call that was approved".
- **Changed:** when LumoAuth cannot release an approval for one exact call, the Guard blocks every call that needs
  a LumoAuth approval, and it asks nobody for an approval that cannot be used. No setting turns this off. You see
  the line "This LumoAuth deployment cannot bind an approval to one call" once in OpenClaw's log, and in `status`,
  `/lumoauth` and `doctor`. Approvals in OpenClaw still work: set `approvals` to `host` in `config.json`. With
  `auto`, the Guard asks in OpenClaw until OpenClaw restarts.
- **Changed:** a call whose arguments are not plain JSON cannot be approved through LumoAuth, because such a call
  has no digest. Examples are a number that is not finite and a text with half of a surrogate pair. The Guard
  blocks the call with that reason and asks nobody. The same holds when a part of the capability is longer than
  128 characters, because LumoAuth would cut it. Granted calls and approvals in OpenClaw are not affected.
- **Changed:** `status`, `/lumoauth` and `doctor` show when LumoAuth approvals cannot be bound to a call. The
  README lists the two new things that the Guard sends: the digest in the approval request, and the request that
  uses the approval.
- **Changed:** reporting is opt-in, as the LumoAuth Guard contract requires (SPEC §3.1). `receipts` now defaults to
  `false`, and the new setting `reportUsage` defaults to `false`. `openclaw lumoauth setup` asks about each one,
  and the default answer is no. In a script, `--receipts` and `--report-usage` say yes, and `--yes` alone says no.
  Approval requests still send the call's title and argument lines, because the person needs them to decide.
- **Changed, after an upgrade:** setup of 0.1.0 to 0.1.3 wrote `"receipts": true` into `config.json`, so a Guard
  that you set up with one of them keeps sending receipts. A `config.json` without a `receipts` key sent receipts
  in those versions and now sends none. To send them again, add `"receipts": true` to `config.json`, or run
  `openclaw lumoauth setup --force --receipts`, which enrolls a new agent.
- **Changed, after an upgrade:** token counts stop, because no earlier setup wrote `reportUsage`. They were sent
  only when you had turned on `plugins.entries.lumoauth.hooks.allowConversationAccess` in OpenClaw. To keep
  sending them, add `"reportUsage": true` to `config.json`.
- **Changed:** while receipts are off, the Guard sends no receipt for any decision and keeps none. It deletes the
  receipts that an earlier run saved in `receipts-queue.jsonl`. When you turn receipts off while OpenClaw runs,
  the receipts that are still queued are discarded. Decisions, approvals and the rules for untrusted input stay the same.
- **Changed:** setup's self-test sends its test receipt only when receipts are on. Otherwise it prints
  "skipped (receipts are off)".
- **Added:** `status` and `/lumoauth` show whether receipts and token counts are on. When token counts are on
  but OpenClaw does not give the plugin the model's token numbers, setup and `status` print the command that
  allows it. Setup does not change that OpenClaw setting itself.
- **Added:** the README lists what the Guard sends to LumoAuth.
- **Changed:** the copy of the LumoAuth Guard contract in the package is the current one. It adds the six risk
  tiers and their meanings as one list (SPEC §4.2) and the rules for agents built on a framework (SPEC §11,
  `catalog/sdk.json`). The plugin's own decisions do not change.

## 0.1.3 — 2026-12-17

- **Security:** approval text hides more secrets: members named like passwords, tokens, keys or cookies inside
  nested values, and secrets inside a value, such as a `Bearer` token, a password in a URL, `curl -u`,
  `--password …`, `API_KEY=…`, private keys and well-known token formats. This text also goes to LumoAuth
  when an approval is asked there.
- **Added:** `approvalDetails` (`arguments` or `none`, default `arguments`). With `none`, approval requests
  through LumoAuth (app, Slack, Discord) carry no argument values, only the tool, reason, capability and risk.
  Approvals on this machine still show the arguments.
- **Fixed:** the README said that argument values never leave the machine. That is true for receipts, which
  hold only a digest, but not for approval requests through LumoAuth. The README now says what each one sends.
- **Security:** after untrusted input, `web_fetch` now asks for approval when the session has also read private
  data: files, memory, sessions, MCP tool results, or any other tool whose result is not public. A web address
  can carry that data out. Browsing alone (search and fetch) still never asks. To ask after every untrusted
  input instead, add `egress` to `taint.escalate`.
- **Security:** after the agent read untrusted content, an earlier "Allow always" for a capability that is not
  granted no longer lets a call through without asking. Taint now applies to capabilities that are not granted
  too, so such a call asks every time, with the reason "After the agent read untrusted content". This follows
  the LumoAuth Guard contract: taint approvals are never remembered.

## 0.1.2 — 2026-12-16

- **Fixed:** `doctor` (and `openclaw security audit`) no longer counts a value that `openclaw.json` takes from a
  variable (`${OPENAI_API_KEY}`) or a SecretRef as a plaintext secret. Only secrets that are written in
  `openclaw.json`, or in a file that it includes, count.
- **Fixed:** setup no longer says how many capabilities the preset ticks, because the approval page starts with
  fewer: only those that just read. Setup now shows the number that LumoAuth reports for the page, when LumoAuth
  reports it.

## 0.1.1 — 2026-11-20

- Ready for ClawHub: `package.json` declares the OpenClaw release that the plugin is built and tested against (`openclaw.build.openclawVersion`: 2026.11.5), which ClawHub requires.

## 0.1.0 — 2026-11-20

First release of LumoAuth Guard for OpenClaw (plugin id `lumoauth`), built to the LumoAuth Guard contract v1.

- Checks every tool call in a `before_tool_call` hook at priority -1000: allowed, sent for approval, or blocked.
- Hard rules that no setting removes: the Guard's files, OpenClaw's configuration and credentials, plugin management, OpenClaw's admin commands, credential stores and browser profiles. Approval for `.env`, key files, start-up files, crontab and `at`.
- Calls through `dispatch_action` are checked as the tool that they run (tool-search ids included), with one decision and one receipt per call.
- Path checks for absolute and home paths in any argument of MCP and plugin tools; installed skills are readable but not writable.
- Shell and code scanning: path tokens (with symlinks resolved), protected paths inside strings, admin commands, package changes to OpenClaw or the Guard, stopping OpenClaw, and protected environment variables.
- Capabilities from LumoAuth (`local` mode) or the Ask API (`server` mode), with an offline grace.
- Taint: after untrusted input, actions that send data out need approval; so does writing standing instructions.
- Approvals in the LumoAuth app (push) or in OpenClaw (`requireApproval`). **Allow always** is offered only for capabilities that are not granted, and kept per session and capability.
- Audit receipts for every decision (`after_tool_call` completes them), batched, with back-off, and kept on disk when OpenClaw exits before delivery.
- `openclaw lumoauth setup | status | doctor | lock | unlock | reset` and the `/lumoauth` chat command. Doctor findings are also registered as a security-audit collector.
- The `lumoauth-guard` skill.
- No runtime dependencies. Node 24 or later.
