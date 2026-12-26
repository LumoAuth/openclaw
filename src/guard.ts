import { randomBytes } from 'node:crypto';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { approvalArgumentLines, approvalText, cut } from './core/approval-text.ts';
import { ActionNameTooLong, bindCall, callAuthorizationDetails, isSameCall, NoCanonicalForm, type BoundCall, type CallAuthorizationDetails } from './core/call-digest.ts';
import { argumentsSha256 } from './core/canonical-json.ts';
import { loadContract, type Contract } from './core/catalog.ts';
import { classify, type ClassifyResult } from './core/classify.ts';
import { decide, REASON_TEXT, type Decision, type ReasonCode } from './core/decide.ts';
import { compileShellRules, evaluateHardRules, type CompiledShellRules, type HardRuleResult } from './core/hard-rules.ts';
import { buildPathRules, type GuardEnv, type PathRules } from './core/paths.ts';
import { RememberedApprovals, TaintTracker } from './core/session-memory.ts';
import { agentPortalUrl, type GuardConfig } from './config.ts';
import { GuardHome } from './guard-home.ts';
import { buildGuardEnv, resolveHostPaths, runCwdForAgent, type HostPaths } from './host/host-env.ts';
import type {
  AfterToolCallEvent,
  ApprovalResolution,
  BeforeToolCallEvent,
  BeforeToolCallResult,
  LlmOutputEvent,
  OpenClawConfigLike,
  PluginLogger,
  ToolHookContext,
} from './host/openclaw-types.ts';
import { AgentClient, type ToolCallReceipt } from './lumoauth/agent-client.ts';
import type { FetchFn } from './lumoauth/http.ts';
import { LumoAuthError } from './lumoauth/http.ts';
import { ReceiptQueue } from './lumoauth/receipts.ts';
import { SnapshotStore } from './lumoauth/snapshot.ts';
import { packageRoot, packageVersion } from './package-root.ts';

export const HOST = 'openclaw';
export const PLUGIN_ID = 'lumoauth';
/** Hook timeout that this plugin registers with (OpenClaw's default for before_tool_call is 15 s). */
export const DEFAULT_HOOK_TIMEOUT_MS = 180_000;
/** Approval wait for the host's approval UI (SPEC §10.1). */
export const HOST_APPROVAL_TIMEOUT_MS = 120_000;
const PUSH_POLL_MS = 2_000;
const RECENT_MAX = 20;
const STATUS_WRITE_MS = 10_000;
const USAGE_FLUSH_MS = 60_000;
const ASK_CACHE_MS = 30_000;
/** §4.1a: how long the decision for a dispatched call covers the inner call. */
const PRE_DECISION_MS = 60_000;

export interface RecentDecision {
  at: string;
  tool: string;
  capability: string;
  decision: ToolCallReceipt['decision'];
  reason: string;
}

export interface GuardOptions {
  home: GuardHome;
  logger?: PluginLogger | undefined;
  /** The live OpenClaw config (openclaw.json). */
  hostConfig?: (() => OpenClawConfigLike | undefined) | undefined;
  /** The folder that OpenClaw stored for a session, when the session does not work in the workspace. */
  sessionCwd?: ((ctx: ToolHookContext) => Promise<string | undefined>) | undefined;
  /** process.env by default. */
  env?: NodeJS.ProcessEnv | undefined;
  /** os.homedir() by default. */
  osHome?: string | undefined;
  /** OpenClaw's resolved state dir, when the host can tell. */
  stateDir?: (() => string | undefined) | undefined;
  pluginDir?: string | undefined;
  fetchFn?: FetchFn | undefined;
  now?: (() => number) | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
  /** Push approvals give up this long before the host's hook timeout. */
  hookTimeoutMs?: (() => number) | undefined;
  platform?: string | undefined;
}

interface LoadedState {
  config: GuardConfig;
  issues: string[];
  client: AgentClient;
  signature: string;
}

type PushOutcome =
  /** Approved, and LumoAuth released the approval for this exact call (redeemed). */
  | { kind: 'approved' }
  | { kind: 'refused' }
  | { kind: 'expired'; where: string }
  /** Approved, but the Guard stops the call now: a lock, a suspended agent or a hard rule. */
  | { kind: 'blocked'; decision: Decision; hard: HardRuleResult }
  /** No person could be asked through LumoAuth. `auto` asks in OpenClaw instead. */
  | { kind: 'unavailable'; code: string; text: string }
  /** The call cannot be bound to a LumoAuth approval, or the approval was not released for it. It does not run. */
  | { kind: 'stopped'; code: BindingReason; detail?: string; text: string };

/** Reason codes of a call that a LumoAuth approval cannot release (SPEC §11.7; `tool_name` as in §11.3). */
export type BindingReason = 'unbindable' | 'tool_name' | 'call_changed';

/** Reason texts (contract/vectors/sdk-guard.json `reasons`). */
export const BINDING_REASON_TEXT: Record<BindingReason, string> = {
  unbindable: 'The arguments have no canonical form, so the call cannot be approved',
  tool_name: 'LumoAuth cannot authorize a tool with this name',
  call_changed: 'The call is not the call that was approved',
};

/** What a refusal of the redemption means, by the server's error code. */
const REDEEM_REFUSAL_TEXT: Record<string, string> = {
  not_found: 'LumoAuth does not have this approval request',
  not_approved: 'the request is not approved',
  call_mismatch: 'the approval is for a different call',
  amount_mismatch: 'the approval is for a different amount',
  grant_used: 'the approval was used before',
  grant_not_active: 'the approval was not used within 10 minutes of the answer',
  limit_exceeded: 'a limit rule in LumoAuth stopped the call',
  rate_limited: 'the agent sent too many requests',
  temporarily_unavailable: 'LumoAuth could not record the use of the approval',
  invalid_request: 'LumoAuth did not accept the request',
  call_required: 'LumoAuth did not accept the request',
  amount_required: 'LumoAuth did not accept the request',
};

/** The redeem route is missing: a LumoAuth approval cannot be bound to one call (shown once in the log, and by status and doctor). */
export const REDEEM_UNSUPPORTED_CODE = 'redeem_unsupported';
export const REDEEM_UNSUPPORTED_TEXT = 'this LumoAuth deployment cannot bind an approval to one call';
export const REDEEM_UNSUPPORTED_NOTICE =
  'This LumoAuth deployment cannot bind an approval to one call, so the Guard blocks every call that needs a LumoAuth approval. ' +
  'Approvals in OpenClaw still work: set "approvals" to "host" in the Guard config.json. With "auto", the Guard asks in OpenClaw until OpenClaw restarts.';

/** The call as the host holds it at this moment. */
interface CallBinding {
  bound: BoundCall | undefined;
  /** Why the call has no private copy and no digest. */
  unbindable: string;
  /** Is the host's call still the bound call? */
  unchanged: () => boolean;
}

/** Where a LumoAuth approval can be answered, from the server's `delivery` list (§7.5). */
export function approvalWhere(delivery: string[] | undefined): string {
  const names: Record<string, string> = { push: 'on your phone', slack: 'in Slack', discord: 'in Discord', inbox: 'in the LumoAuth approvals inbox' };
  const parts = (delivery ?? []).map((d) => (Object.hasOwn(names, d) ? names[d]! : `in ${d}`)).filter((v, i, a) => a.indexOf(v) === i);
  if (parts.length === 0) return 'in the LumoAuth app';
  if (parts.length === 1) return parts[0]!;
  return `${parts.slice(0, -1).join(', ')} or ${parts.at(-1)}`;
}

/**
 * A request that LumoAuth took but that notified nobody: it waits only in
 * the owner's approvals inbox on the web (no app, no approval channel).
 * A server that sends no `delivery` list does not say, so this is false.
 */
export function reachedOnlyInbox(delivery: string[] | undefined): boolean {
  return delivery !== undefined && delivery.every((d) => d === 'inbox');
}

/** With `approvals: auto`, how long the Guard asks in OpenClaw after a request reached only the inbox. */
export const INBOX_ONLY_PAUSE_MS = 3_600_000;
export const INBOX_ONLY_CODE = 'inbox_only';
export const INBOX_ONLY_TEXT = 'LumoAuth reached no app and no approval channel of the owner';

/** One sentence for the operator for each refusal of the create call (by the server's error code). */
export const CREATE_REFUSAL_TEXT: Record<string, string> = {
  on_behalf_of_required: "this agent has no owner in LumoAuth. Set an owner on the agent's page in LumoAuth.",
  owner_unavailable: "the account of the agent's owner cannot answer in LumoAuth. It is deactivated, blocked or deleted. Set another owner on the agent's page.",
  plan_limit_reached:
    "your organization used this month's approval requests of its plan. Approvals in OpenClaw still work. The count starts again next month, and a paid plan has no monthly limit.",
  too_many_pending_approvals: 'too many approval requests of this agent still wait for an answer. Answer or wait for them, then try again.',
  limit_exceeded: 'a limit rule of your organization refuses this action.',
};

export interface PendingApproval {
  since: string;
  tool: string;
  capability: string;
  where: string;
  /** The page where the owner answers after signing in (no credential in it). */
  url?: string;
}

/** The last time that LumoAuth could not ask the owner (shown by status and doctor). */
export interface ApprovalProblem {
  at: string;
  code: string;
  text: string;
}

type ReceiptBase = Omit<ToolCallReceipt, 'decision'>;

interface BlockExtra {
  hard: HardRuleResult;
  classified: ClassifyResult;
  config: GuardConfig;
  /** For approvals_off: why approval was needed. */
  underlying?: ReasonCode | undefined;
}

const silentLogger: PluginLogger = { info() {}, warn() {}, error() {} };

/**
 * LumoAuth Guard for one OpenClaw process: classifies each tool call,
 * applies the hard rules and the decision order (SPEC §5, §6), asks for
 * approvals, and reports receipts.
 */
export class Guard {
  readonly home: GuardHome;
  readonly taint = new TaintTracker();
  /** SPEC §6.3: sessions that ran a tool without publicResult, within the taint window. */
  readonly privateData = new TaintTracker();
  readonly remembered = new RememberedApprovals();
  readonly snapshots: SnapshotStore;
  readonly receipts: ReceiptQueue;
  readonly recent: RecentDecision[] = [];
  private readonly opts: GuardOptions;
  private readonly logger: PluginLogger;
  private readonly contract: Contract;
  private readonly now: () => number;
  private state: LoadedState | null = null;
  private stateError: string | undefined;
  private configStamp = '';
  private envCache = new Map<string, { env: GuardEnv; rules: PathRules; shell: CompiledShellRules }>();
  private envSignature = '';
  private readonly askCache = new Map<string, number>();
  private readonly pendingFallback = new Map<string, string[]>();
  /** §4.1a pre-decisions: (session, dispatched tool, argument digest) → the wrapper's receipt key. */
  private readonly preDecisions = new Map<string, { wrapperKey: string; expiresAt: number }>();
  /** An inner call allowed by a pre-decision completes the wrapper's receipt. */
  private readonly callAliases = new Map<string, string>();
  /** LumoAuth approvals that are being waited for (shown by status). */
  readonly pendingApprovals = new Set<PendingApproval>();
  private refreshTimer: NodeJS.Timeout | undefined;
  private statusTimer: NodeJS.Timeout | undefined;
  private usageTimer: NodeJS.Timeout | undefined;
  private started = false;
  private exitFlushTried = false;
  private exitHooks = false;
  private usageTokens = 0;
  private callCounter = 0;
  /** Set when server mode had to fall back to the snapshot (shown by status). */
  serverModeIssue: string | null = null;
  /** Set when LumoAuth has no redeem route, so that its approvals cannot be bound to a call (shown by status and doctor). */
  approvalBindingIssue: string | null = null;
  /** No LumoAuth approval is asked while this is set: for the life of the process, or until the agent changes. */
  private redeemUnsupported = false;
  private saidRedeemUnsupported = false;
  /** `approvals: auto`: until this time no LumoAuth request is created, because the last one reached only the inbox. */
  private inboxOnlyUntil = 0;
  /** The last time that LumoAuth could not ask the owner; null after a request that a person could answer. */
  lastApprovalProblem: ApprovalProblem | null = null;
  lastStatusWrite = 0;

  constructor(opts: GuardOptions) {
    this.opts = opts;
    this.home = opts.home;
    this.logger = opts.logger ?? silentLogger;
    this.contract = loadContract();
    this.now = opts.now ?? Date.now;
    this.snapshots = new SnapshotStore(() => this.loadState()?.client ?? null, this.now);
    this.receipts = new ReceiptQueue({
      send: async (calls) => {
        const st = this.loadState();
        if (!st) throw new LumoAuthError('client', 'LumoAuth Guard is not set up');
        await st.client.reportToolCalls(calls);
      },
      log: this.logger,
      now: this.now,
      spoolPath: join(this.home.dir, 'receipts-queue.jsonl'),
      // SPEC §3.1: with receipts off nothing is sent, also not what was queued or spooled while they were on.
      disabled: () => {
        const st = this.loadState();
        return st !== null && !st.config.receipts;
      },
    });
  }

  // -------------------------------------------------------------------------
  // lifecycle

  /** Start background work (snapshot refresh, receipt flush, status file). Idempotent. */
  start(opts: { viaService?: boolean } = {}): void {
    if (this.started) return;
    this.started = true;
    // Receipts that an earlier process could not deliver (receipts-queue.jsonl).
    if (existsSync(this.home.dir)) this.receipts.claimSpool();
    this.receipts.start();
    // The gateway stops the service (stop() spools what is left); other
    // processes (openclaw agent --local) are short-lived and just exit.
    if (!opts.viaService) {
      this.exitHooks = true;
      process.on('beforeExit', this.onBeforeExit);
      process.on('exit', this.onExit);
    }
    const tick = () => {
      const st = this.loadState();
      if (st) void this.snapshots.refresh();
      this.scheduleRefresh();
    };
    tick();
    this.statusTimer = setInterval(() => this.writeStatusFile(), STATUS_WRITE_MS);
    this.statusTimer.unref?.();
    this.usageTimer = setInterval(() => void this.flushUsage(), USAGE_FLUSH_MS);
    this.usageTimer.unref?.();
  }

  private scheduleRefresh(): void {
    if (this.refreshTimer) clearTimeout(this.refreshTimer);
    const seconds = this.state?.config.refreshSeconds ?? 60;
    this.refreshTimer = setTimeout(() => {
      const st = this.loadState();
      if (st) void this.snapshots.refresh();
      this.scheduleRefresh();
    }, seconds * 1000);
    this.refreshTimer.unref?.();
  }

  /** Short-lived processes (openclaw agent --local): try once to deliver before exiting. */
  private readonly onBeforeExit = (): void => {
    if (this.exitFlushTried || this.receipts.size === 0 || !this.state) return;
    this.exitFlushTried = true;
    this.receipts.sweepPending();
    void this.receipts.flush(true);
  };

  /** At exit, keep what was not delivered for the next process. */
  private readonly onExit = (): void => {
    if (!this.state) return;
    this.receipts.spoolNow();
    this.writeStatusFile();
  };

  async stop(): Promise<void> {
    if (this.exitHooks) {
      process.off('beforeExit', this.onBeforeExit);
      process.off('exit', this.onExit);
      this.exitHooks = false;
    }
    if (this.refreshTimer) clearTimeout(this.refreshTimer);
    if (this.statusTimer) clearInterval(this.statusTimer);
    if (this.usageTimer) clearInterval(this.usageTimer);
    this.receipts.stop();
    this.started = false;
    this.receipts.sweepPending();
    await Promise.race([this.receipts.flush(true), new Promise((r) => setTimeout(r, 3000).unref?.())]);
    if (this.state) this.receipts.spoolNow();
    this.writeStatusFile();
  }

  // -------------------------------------------------------------------------
  // state

  private stamp(path: string): string {
    try {
      const s = statSync(path);
      return `${s.mtimeMs}:${s.size}:${s.ino}`;
    } catch {
      return 'missing';
    }
  }

  /** The config and client, reloaded when config.json or the key changes. Null when not set up. */
  loadState(): LoadedState | null {
    const stamp = `${this.stamp(this.home.configPath)}|${this.stamp(this.home.keyPath)}`;
    if (stamp === this.configStamp) return this.state;
    this.configStamp = stamp;
    const loaded = this.home.readConfig();
    if (!loaded.config) {
      this.state = null;
      this.stateError = loaded.exists ? loaded.error : undefined;
      this.snapshots.clear();
      return null;
    }
    if (!this.home.hasKey()) {
      this.state = null;
      this.stateError = 'agent-key.pem is missing';
      this.snapshots.clear();
      return null;
    }
    let key;
    try {
      key = this.home.readKey();
    } catch (err) {
      this.state = null;
      this.stateError = `agent-key.pem cannot be used: ${(err as Error).message}`;
      this.snapshots.clear();
      return null;
    }
    const c = loaded.config;
    const signature = [c.baseUrl, c.orgId, c.agentId, c.keyId, c.issuer, c.tokenEndpoint].join('|');
    const sameAgent = this.state?.signature === signature;
    const client = sameAgent
      ? this.state!.client
      : new AgentClient({
          baseUrl: c.baseUrl,
          orgId: c.orgId,
          agentId: c.agentId,
          issuer: c.issuer,
          tokenEndpoint: c.tokenEndpoint,
          keyId: c.keyId,
          key,
          fetchFn: this.opts.fetchFn,
          now: this.now,
          userAgent: `lumoauth-openclaw/${packageVersion()}`,
        });
    if (!sameAgent) {
      this.snapshots.clear();
      this.askCache.clear();
      // Another agent or another LumoAuth: what was learned about the redeem route no longer holds.
      this.redeemUnsupported = false;
      this.approvalBindingIssue = null;
      this.inboxOnlyUntil = 0;
      this.lastApprovalProblem = null;
    }
    this.state = { config: c, issues: loaded.issues, client, signature };
    this.stateError = undefined;
    this.envCache.clear();
    if (this.started) this.scheduleRefresh();
    return this.state;
  }

  get setupError(): string | undefined {
    return this.stateError;
  }

  private hostPaths(config: OpenClawConfigLike | undefined): HostPaths {
    const env = this.opts.env ?? process.env;
    const paths = resolveHostPaths(env, config, this.opts.osHome);
    const fromHost = this.opts.stateDir?.();
    if (fromHost && fromHost !== paths.stateDir && !env.OPENCLAW_STATE_DIR) {
      return resolveHostPaths({ ...env, OPENCLAW_STATE_DIR: fromHost }, config, this.opts.osHome);
    }
    return paths;
  }

  /** The rules for one call, with the folder that its session works in. */
  private async rulesForCall(config: GuardConfig, ctx: ToolHookContext): Promise<{ env: GuardEnv; rules: PathRules; shell: CompiledShellRules }> {
    let cwd: string | undefined;
    try {
      cwd = await this.opts.sessionCwd?.(ctx);
    } catch (err) {
      this.logger.warn(`LumoAuth Guard: the working directory of the session could not be read: ${(err as Error)?.message ?? err}`);
    }
    return this.rulesFor(config, ctx.agentId, cwd?.trim() || runCwdForAgent(this.opts.hostConfig?.(), ctx.agentId));
  }

  private rulesFor(config: GuardConfig | null, agentId?: string, sessionCwd?: string): { env: GuardEnv; rules: PathRules; shell: CompiledShellRules } {
    const hostConfig = this.opts.hostConfig?.();
    const sig = JSON.stringify([
      hostConfig?.agents?.defaults?.workspace,
      Array.isArray(hostConfig?.agents?.list) ? hostConfig.agents.list.map((a: any) => [a?.id, a?.workspace]) : null,
      config?.extraProtectedPaths,
      config?.allowPaths,
    ]);
    if (sig !== this.envSignature) {
      this.envCache.clear();
      this.envSignature = sig;
    }
    const key = JSON.stringify([agentId, sessionCwd]);
    const hit = this.envCache.get(key);
    if (hit) return hit;
    const env = buildGuardEnv({
      paths: this.hostPaths(hostConfig),
      config: hostConfig,
      agentId,
      sessionCwd,
      guardHome: this.home.dir,
      pluginDir: this.opts.pluginDir ?? safePackageRoot(),
      extraProtectedPaths: config?.extraProtectedPaths ?? [],
      allowPaths: config?.allowPaths ?? [],
      ...(this.opts.platform ? { platform: this.opts.platform } : {}),
    });
    const rules = buildPathRules(env);
    const entry = { env, rules, shell: compileShellRules(rules, env) };
    if (this.envCache.size > 64) this.envCache.clear();
    this.envCache.set(key, entry);
    return entry;
  }

  // -------------------------------------------------------------------------
  // before_tool_call

  /** The before_tool_call hook. Never throws: an internal error blocks the call (fail closed). */
  async beforeToolCall(event: BeforeToolCallEvent, ctx: ToolHookContext = {}): Promise<BeforeToolCallResult | undefined> {
    try {
      return await this.evaluate(event, ctx);
    } catch (err) {
      this.logger.error(`LumoAuth Guard: internal error while checking ${safeToolName(event)}: ${(err as Error)?.message ?? err}`);
      return {
        block: true,
        blockReason: 'LumoAuth Guard could not check this call because of an internal error, so it was blocked to be safe. The owner can run `openclaw lumoauth doctor`.',
      };
    }
  }

  private async evaluate(event: BeforeToolCallEvent, ctx: ToolHookContext): Promise<BeforeToolCallResult | undefined> {
    if (!this.started) this.start();
    const nowMs = this.now();
    const toolName = hostToolName(event, ctx);
    // SPEC §11.7: the call is copied here. The copy is what the Guard judges,
    // what a person is asked about through LumoAuth, and what then runs.
    const binding: CallBinding = { bound: undefined, unbindable: '', unchanged: () => false };
    try {
      const bound = bindCall(toolName, event?.params);
      binding.bound = bound;
      binding.unchanged = () => isSameCall(bound, hostToolName(event, ctx), event?.params);
    } catch (err) {
      binding.unbindable = err instanceof NoCanonicalForm ? err.message : 'the arguments cannot be read';
    }
    const params =
      binding.bound?.arguments ?? (event?.params && typeof event.params === 'object' && !Array.isArray(event.params) ? event.params : {});
    const session = sessionKey(ctx, event);
    const callKey = this.callKey(event, ctx, toolName);
    const base: ReceiptBase = {
      tool: cut(toolName, 200),
      arguments_sha256: argumentsSha256(params),
      occurred_at: rfc3339(nowMs),
    };

    const st = this.loadState();
    // 1. Local lock.
    if (this.home.isLocked()) {
      return this.blocked(base, toolName, '-', { outcome: 'block', reason: 'locked', receiptDecision: 'blocked' });
    }
    // 2. Not set up.
    if (!st) {
      return this.blocked(base, toolName, '-', { outcome: 'block', reason: 'not_set_up', receiptDecision: 'blocked' });
    }
    const config = st.config;

    // Taint from the requester (§6.3): the session's last message came from someone other than the owner.
    if (config.taint.enabled && ctx.requester?.senderIsOwner === false) this.taint.mark(session, config.taint.windowSeconds, nowMs);
    const tainted = config.taint.enabled && this.taint.isTainted(session, nowMs);
    const holdsPrivateData = config.taint.enabled && this.privateData.isTainted(session, nowMs);

    // Classification and hard rules.
    const { env, rules, shell } = await this.rulesForCall(config, ctx);
    const classified = classify(this.contract.host, this.contract.mcpVerbs, env, {
      toolName,
      params,
      derivedPaths: Array.isArray(event.derivedPaths) ? event.derivedPaths : undefined,
    });
    const c = classified.classification;
    if (c.server) base.server_id = c.server.slice(0, 100);
    // §4.1a: a dispatched call is decided as itself; its receipt names it.
    const decidedArgs = classified.dispatched?.args ?? params;
    const decidedTool = classified.dispatched ? classified.dispatched.rawName : toolName;
    if (classified.dispatched) {
      base.tool = cut(decidedTool, 200);
      base.arguments_sha256 = argumentsSha256(decidedArgs);
    }
    const hard = evaluateHardRules(classified, rules, shell, env, { tainted });

    // §4.1a: the host also runs a dispatched tool through this hook; the
    // wrapper's decision covers that one call (no second prompt or receipt).
    if (!c.dispatchedBy && hard.rule !== 'deny') {
      const wrapperKey = this.takePreDecision(session, c.tool, base.arguments_sha256!);
      if (wrapperKey) {
        this.callAliases.set(callKey, wrapperKey);
        if (this.callAliases.size > 1000) {
          const first = this.callAliases.keys().next().value;
          if (first !== undefined) this.callAliases.delete(first);
        }
        this.logger.debug?.(`LumoAuth Guard: ${cut(toolName, 80)} runs under the decision for its dispatch_action call`);
        return undefined;
      }
    }

    // 4. Snapshot (refreshed before the decision when older than refreshSeconds).
    // A cold start (no snapshot yet) may wait longer than a routine refresh.
    if (hard.rule !== 'deny') await this.snapshots.ensureFresh(config.refreshSeconds, this.snapshots.snapshot ? 5_000 : 10_000);
    let snapshot = this.snapshots.view();

    // 5. Server mode: the Ask API decides whether the capability is granted.
    let serverAllowed: boolean | undefined;
    let auditId: string | undefined;
    if (config.decisionMode === 'server' && hard.rule === null && snapshot && snapshot.status === 'active') {
      const r = await this.askServer(st, c.capability, c.tool, c.server);
      serverAllowed = r.allowed;
      auditId = r.auditId;
      snapshot = this.snapshots.view() ?? snapshot;
    }
    if (auditId && /^[0-9a-f]{16}$/.test(auditId)) base.audit_id = auditId;

    const decision = decide({
      classification: c,
      hardRule: hard.rule,
      state: { locked: false, setUp: true },
      snapshot,
      tainted,
      holdsPrivateData,
      config,
      serverAllowed,
    });

    if (decision.outcome === 'block') {
      // With approvals off, say why approval was needed (the grant hint only helps for "not granted").
      const underlying =
        decision.reason === 'approvals_off'
          ? decide({ classification: c, hardRule: hard.rule, state: { locked: false, setUp: true }, snapshot, tainted, holdsPrivateData, config: { ...config, approvals: 'host' }, serverAllowed }).reason
          : undefined;
      return this.blocked(base, decidedTool, c.capability, decision, { hard, classified, config, underlying });
    }

    if (decision.outcome === 'allow') {
      this.allowRan(base, callKey, decidedTool, c.capability, 'allowed', 'granted', classified, session, config);
      return undefined;
    }

    // 7. Approval. "Allow always" applies only to a capability that is not
    // granted (§6.4): hard-rule and taint approvals are asked every time.
    const hardApproval = decision.reason === 'hard_rule_approve';
    const rememberable = config.rememberApprovals && decision.reason === 'not_granted';
    if (rememberable && this.remembered.has(session, c.capability)) {
      this.allowRan(base, callKey, decidedTool, c.capability, 'approved', 'remembered', classified, session, config);
      return undefined;
    }

    const text = approvalText({
      classification: c,
      args: decidedArgs,
      commandArgs: classified.entry?.commandArgs,
      why: REASON_TEXT[decision.reason],
      hardRule: hardApproval,
    });

    let channel = this.channelFor(config);
    if (channel === 'lumoauth') {
      // §3.1 approvalDetails: "none" keeps argument values out of the LumoAuth request.
      const withArgs = config.approvalDetails !== 'none';
      const pushText = withArgs
        ? text
        : approvalText({ classification: c, args: {}, why: REASON_TEXT[decision.reason], hardRule: hardApproval });
      /** SPEC §11.7: the machine and the agent can change while a person decides, so the call is decided again. */
      const recheck = async (): Promise<PushOutcome | null> => {
        const stopped = (again: Decision, hardAgain?: HardRuleResult): PushOutcome => ({ kind: 'blocked', decision: again, hard: hardAgain ?? { rule: null } });
        if (this.home.isLocked()) return stopped({ outcome: 'block', reason: 'locked', receiptDecision: 'blocked' });
        const now = this.loadState();
        if (!now) return stopped({ outcome: 'block', reason: 'not_set_up', receiptDecision: 'blocked' });
        const machine = await this.rulesForCall(now.config, ctx);
        const call = classify(this.contract.host, this.contract.mcpVerbs, machine.env, {
          toolName,
          params,
          derivedPaths: Array.isArray(event.derivedPaths) ? event.derivedPaths : undefined,
        });
        const tainted = now.config.taint.enabled && this.taint.isTainted(session, this.now());
        const hardNow = evaluateHardRules(call, machine.rules, machine.shell, machine.env, { tainted });
        if (hardNow.rule !== 'deny') await this.snapshots.ensureFresh(now.config.refreshSeconds, 5_000);
        const again = decide({
          classification: call.classification,
          hardRule: hardNow.rule,
          state: { locked: false, setUp: true },
          snapshot: this.snapshots.view(),
          tainted,
          holdsPrivateData: now.config.taint.enabled && this.privateData.isTainted(session, this.now()),
          config: now.config,
          serverAllowed,
        });
        if (again.outcome === 'block') return stopped(again, hardNow);
        if (hardNow.rule === 'approve' && (hard.rule !== 'approve' || hard.class !== hardNow.class)) {
          return { kind: 'stopped', code: 'call_changed', detail: 'new_rule', text: 'A rule that the owner was not shown protects this call now' };
        }
        return null;
      };
      const push = await this.pushApproval(
        st,
        base,
        pushText,
        callKey,
        {
          classification: c,
          why: REASON_TEXT[decision.reason],
          args: withArgs ? approvalArgumentLines({ args: decidedArgs, commandArgs: classified.entry?.commandArgs }) : [],
        },
        binding,
        recheck,
      );
      if (push.kind === 'blocked') return this.blocked(base, decidedTool, c.capability, push.decision, { hard: push.hard, classified, config });
      if (push.kind === 'approved') {
        // LumoAuth released the approval for this exact call. The host runs the private copy.
        this.allowRan(base, callKey, decidedTool, c.capability, 'approved', decision.reason, classified, session, config);
        return { params: binding.bound!.arguments };
      }
      if (push.kind === 'stopped') {
        // SPEC §11.7: no other approval channel is tried for this call.
        const reason = push.detail ? `${push.code}:${push.detail}` : push.code;
        this.record({ ...base, decision: 'blocked', outcome: 'not_run', error_code: push.code }, decidedTool, c.capability, reason);
        this.logger.info(`LumoAuth Guard: blocked ${cut(decidedTool, 80)} (${c.capability}): ${reason}`);
        return {
          block: true,
          blockReason:
            push.code === 'call_changed'
              ? `LumoAuth Guard blocked this call. ${push.text}.`
              : this.blockText(`${REASON_TEXT[decision.reason]}, and LumoAuth cannot be asked about this call: ${push.text}.`, decision.reason, c.capability, config),
        };
      }
      if (push.kind === 'refused' || push.kind === 'expired') {
        const d: ToolCallReceipt['decision'] = push.kind === 'refused' ? 'refused' : 'expired';
        this.record({ ...base, decision: d, outcome: 'not_run', error_code: decision.reason }, decidedTool, c.capability, decision.reason);
        return {
          block: true,
          blockReason: this.blockText(
            push.kind === 'refused'
              ? 'The owner refused this call in LumoAuth.'
              : `No one answered the approval request in time (it was waiting ${push.where}).`,
            decision.reason,
            c.capability,
            config,
          ),
        };
      }
      // Unavailable: `auto` falls back to the host's approval UI for this call.
      const sentence = /[.!?]$/.test(push.text) ? push.text : `${push.text}.`;
      if (config.approvals === 'auto') {
        this.logger.info(`LumoAuth Guard: LumoAuth approval unavailable (${push.code}): ${sentence} Asking in OpenClaw instead.`);
        channel = 'host';
      } else {
        this.record({ ...base, decision: 'denied', outcome: 'not_run', error_code: `approval_${push.code}`.slice(0, 64) }, decidedTool, c.capability, decision.reason);
        this.logger.info(`LumoAuth Guard: blocked ${cut(decidedTool, 80)} (${c.capability}): LumoAuth cannot ask the owner (${push.code}): ${sentence}`);
        return {
          block: true,
          blockReason: this.blockText(`${REASON_TEXT[decision.reason]}, and LumoAuth cannot ask the owner: ${sentence}`, decision.reason, c.capability, config),
        };
      }
    }

    // Host approvals (§10.1): OpenClaw shows the request and resolves it.
    let resolved = false;
    return {
      requireApproval: {
        title: text.title,
        description: text.description,
        severity: text.severity,
        timeoutMs: HOST_APPROVAL_TIMEOUT_MS,
        timeoutReason: 'No one answered the LumoAuth Guard approval request in time.',
        allowedDecisions: rememberable ? ['allow-once', 'allow-always', 'deny'] : ['allow-once', 'deny'],
        pluginId: PLUGIN_ID,
        onResolution: (resolution: ApprovalResolution) => {
          if (resolved) return;
          resolved = true;
          try {
            if (resolution === 'allow-once' || resolution === 'allow-always') {
              if (resolution === 'allow-always' && rememberable) this.remembered.remember(session, c.capability);
              this.allowRan(base, callKey, decidedTool, c.capability, 'approved', decision.reason, classified, session, config);
            } else {
              const d = resolution === 'deny' ? 'refused' : 'expired';
              this.record({ ...base, decision: d, outcome: 'not_run', error_code: decision.reason }, decidedTool, c.capability, `${decision.reason}:${resolution}`);
            }
          } catch (err) {
            this.logger.error(`LumoAuth Guard: could not record an approval answer: ${(err as Error).message}`);
          }
        },
      },
    };
  }

  /**
   * `auto` asks through LumoAuth first, and in OpenClaw when LumoAuth is not
   * available for the call. The request names nobody (it asks the agent's
   * owner), so the choice reads neither the delegation switch nor the owner's id.
   */
  private channelFor(config: GuardConfig): 'lumoauth' | 'host' {
    return config.approvals === 'host' ? 'host' : 'lumoauth';
  }

  private callKey(event: BeforeToolCallEvent, ctx: ToolHookContext, toolName: string): string {
    const id = event?.toolCallId ?? ctx.toolCallId;
    if (typeof id === 'string' && id) return `id:${id}`;
    const key = `seq:${++this.callCounter}`;
    const fk = fallbackKey(event?.runId ?? ctx.runId, sessionKey(ctx, event), toolName);
    const list = this.pendingFallback.get(fk) ?? [];
    list.push(key);
    if (list.length > 50) list.shift();
    this.pendingFallback.set(fk, list);
    if (this.pendingFallback.size > 1000) {
      const first = this.pendingFallback.keys().next().value;
      if (first !== undefined) this.pendingFallback.delete(first);
    }
    return key;
  }

  /**
   * The call will run: taint the session after untrusted input, and hold its
   * receipt for after_tool_call when receipts are on. Taint, private-data
   * marking and pre-decisions never depend on the receipt.
   */
  private allowRan(
    base: ReceiptBase,
    callKey: string,
    toolName: string,
    capability: string,
    decision: 'allowed' | 'approved',
    reason: string,
    classified: ClassifyResult,
    session: string,
    config: GuardConfig,
  ): void {
    if (config.taint.enabled) {
      if (classified.classification.ingestsUntrusted) this.taint.mark(session, config.taint.windowSeconds, this.now());
      if (!classified.classification.publicResult) this.privateData.mark(session, config.taint.windowSeconds, this.now());
    }
    this.pushRecent(toolName, capability, decision, reason);
    if (config.receipts === true) this.receipts.hold(callKey, { ...base, decision });
    if (classified.classification.dispatchedBy && base.arguments_sha256) {
      this.putPreDecision(session, classified.classification.tool, base.arguments_sha256, callKey);
    }
    this.logger.debug?.(`LumoAuth Guard: ${decision} ${toolName} (${capability})${classified.classification.dispatchedBy ? ` via ${classified.classification.dispatchedBy}` : ''}`);
  }

  private preDecisionKey(session: string, tool: string, digest: string): string {
    return `${session}\u0000${tool}\u0000${digest}`;
  }

  private putPreDecision(session: string, tool: string, digest: string, wrapperKey: string): void {
    const now = this.now();
    for (const [k, v] of this.preDecisions) if (v.expiresAt <= now) this.preDecisions.delete(k);
    this.preDecisions.set(this.preDecisionKey(session, tool, digest), { wrapperKey, expiresAt: now + PRE_DECISION_MS });
    while (this.preDecisions.size > 1000) {
      const first = this.preDecisions.keys().next().value;
      if (first === undefined) break;
      this.preDecisions.delete(first);
    }
  }

  /** A pre-decision is used once, within 60 s. */
  private takePreDecision(session: string, tool: string, digest: string): string | undefined {
    const k = this.preDecisionKey(session, tool, digest);
    const v = this.preDecisions.get(k);
    if (!v) return undefined;
    this.preDecisions.delete(k);
    return v.expiresAt > this.now() ? v.wrapperKey : undefined;
  }

  private record(receipt: ToolCallReceipt, toolName: string, capability: string, reason: string): void {
    this.pushRecent(toolName, capability, receipt.decision, reason);
    // SPEC §3.1, §7.4: a receipt is queued only when the owner turned receipts on.
    if (this.state?.config.receipts === true) this.receipts.enqueue(receipt);
  }

  private pushRecent(tool: string, capability: string, decision: ToolCallReceipt['decision'], reason: string): void {
    this.recent.unshift({ at: rfc3339(this.now()), tool: cut(tool, 80), capability, decision, reason });
    if (this.recent.length > RECENT_MAX) this.recent.length = RECENT_MAX;
  }

  private blocked(
    base: ReceiptBase,
    toolName: string,
    capability: string,
    decision: Decision,
    extra?: BlockExtra,
  ): BeforeToolCallResult {
    const receiptDecision = decision.receiptDecision ?? 'blocked';
    this.record({ ...base, decision: receiptDecision, outcome: 'not_run', error_code: decision.reason }, toolName, capability, decision.reason);
    this.logger.info(`LumoAuth Guard: blocked ${cut(toolName, 80)} (${capability}): ${decision.reason}${extra?.hard.class ? ` [${extra.hard.class}]` : ''}`);
    return { block: true, blockReason: this.blockMessage(decision.reason, capability, extra) };
  }

  /** SPEC §6.1: the reason, and for steps 6/7 how the owner can grant it permanently. No capability list, key or token. */
  blockMessage(reason: ReasonCode, capability: string, extra?: BlockExtra): string {
    switch (reason) {
      case 'locked':
        return 'LumoAuth Guard blocked this call. Locked by the owner: run `openclaw lumoauth unlock`.';
      case 'not_set_up':
        return 'LumoAuth Guard blocked this call. LumoAuth Guard is not set up: run `openclaw lumoauth setup`.';
      case 'hard_rule':
        return `LumoAuth Guard blocked this call. ${REASON_TEXT.hard_rule}: ${classLabel(extra?.hard.class)}. Do not try another way to do this.`;
      case 'snapshot_unavailable': {
        const err = this.snapshots.lastError;
        const why = err?.kind === 'auth' ? ' (LumoAuth no longer accepts this agent\'s key)' : err ? ' (LumoAuth cannot be reached)' : '';
        return `LumoAuth Guard blocked this call. ${REASON_TEXT.snapshot_unavailable}${why}. The owner can run \`openclaw lumoauth status\`.`;
      }
      case 'agent_inactive':
        return `LumoAuth Guard blocked this call. ${REASON_TEXT.agent_inactive} (status: ${this.snapshots.snapshot?.status ?? 'unknown'}).`;
      case 'approvals_off': {
        const why = extra?.underlying && extra.underlying !== 'approvals_off' ? ` (${REASON_TEXT[extra.underlying].toLowerCase()})` : '';
        return this.blockText(`${REASON_TEXT.approvals_off}${why}.`, extra?.underlying ?? reason, capability, extra?.config ?? this.state?.config);
      }
      default:
        return this.blockText(`${REASON_TEXT[reason]}.`, reason, capability, extra?.config ?? this.state?.config);
    }
  }

  private blockText(text: string, reason: ReasonCode, capability: string, config: GuardConfig | undefined): string {
    let msg = `LumoAuth Guard blocked this call. ${text}`;
    if (reason === 'not_granted' && config) {
      msg += ` Ask the owner to add the capability \`${capability}\` to the agent in LumoAuth: ${agentPortalUrl(config)}`;
    }
    return msg;
  }

  // -------------------------------------------------------------------------
  // server mode

  private async askServer(st: LoadedState, capability: string, tool: string, server: string | null): Promise<{ allowed: boolean | undefined; auditId?: string }> {
    const cachedUntil = this.askCache.get(capability);
    if (cachedUntil && cachedUntil > this.now()) return { allowed: true };
    try {
      const r = await st.client.ask(capability, { tool, server, host: HOST });
      if (r.allowed) this.askCache.set(capability, this.now() + ASK_CACHE_MS);
      this.serverModeIssue = null;
      return { allowed: r.allowed, ...(r.auditId ? { auditId: r.auditId } : {}) };
    } catch (err) {
      const e = err as LumoAuthError;
      this.serverModeIssue =
        e?.code === 'plan_limit_reached'
          ? 'The Ask API limit of the plan is reached; the snapshot decides instead.'
          : `The Ask API could not be used (${e?.message ?? 'error'}); the snapshot decides instead.`;
      return { allowed: undefined };
    }
  }

  // -------------------------------------------------------------------------
  // LumoAuth push approvals (§7.5)

  private async pushApproval(
    st: LoadedState,
    base: ReceiptBase,
    text: { title: string; description: string; impact: string },
    callKey: string,
    info: { classification: { capability: string; risk: string; server: string | null }; why: string; args: string[] },
    binding: CallBinding,
    recheck: () => Promise<PushOutcome | null>,
  ): Promise<PushOutcome> {
    const config = st.config;
    // An approval that cannot be redeemed releases nothing, so nobody is asked for one.
    if (this.redeemUnsupported) return { kind: 'unavailable', code: REDEEM_UNSUPPORTED_CODE, text: REDEEM_UNSUPPORTED_TEXT };
    // `auto`: a request reached only the inbox less than an hour ago. Each request counts against
    // the plan's monthly number, so the calls of that hour are asked in OpenClaw without a new request.
    if (config.approvals === 'auto' && this.now() < this.inboxOnlyUntil) return { kind: 'unavailable', code: INBOX_ONLY_CODE, text: INBOX_ONLY_TEXT };
    /** No person could be asked: keep the reason for status and doctor. */
    const unavailable = (code: string, text: string): PushOutcome => {
      this.lastApprovalProblem = { at: rfc3339(this.now()), code, text };
      this.writeStatusFile();
      return { kind: 'unavailable', code, text };
    };
    // SPEC §11.7: the approval is for one exact call. A call without a digest is not asked about.
    const bound = binding.bound;
    if (!bound) {
      return { kind: 'stopped', code: 'unbindable', text: `the arguments have no canonical form, so the call cannot be approved through LumoAuth (${binding.unbindable})` };
    }
    let details: CallAuthorizationDetails;
    try {
      details = callAuthorizationDetails(info.classification.capability, bound.callSha256);
    } catch (err) {
      if (!(err instanceof ActionNameTooLong)) throw err;
      return { kind: 'stopped', code: 'tool_name', text: `${BINDING_REASON_TEXT.tool_name} (${err.message})` };
    }
    // Poll until 10 s before OpenClaw ends the hook; ask LumoAuth to keep the request open as long (§7.5).
    const pollMs = Math.max(10_000, (this.opts.hookTimeoutMs?.() ?? DEFAULT_HOOK_TIMEOUT_MS) - 10_000);
    const deadline = this.now() + pollMs;
    const c = info.classification;
    let created;
    try {
      created = await st.client.createApproval({
        task_id: cut(`${HOST}-${callKey.startsWith('id:') ? callKey.slice(3) : randomBytes(8).toString('hex')}`, 128),
        reason: cut(text.description, 480),
        impact: text.impact,
        // No `on_behalf_of`: LumoAuth asks the agent's own owner (every plan, no delegation switch).
        expires_in: Math.min(600, Math.max(60, Math.round(pollMs / 1000))),
        meta: {
          kind: 'tool_call',
          host: HOST,
          tool: base.tool,
          ...(c.server ? { server: c.server } : {}),
          capability: c.capability,
          risk: c.risk,
          why: info.why,
          title: text.title,
          args: info.args,
          arguments_sha256: base.arguments_sha256 ?? '',
        },
        authorization_details: details,
      });
    } catch (err) {
      // A refusal with a known code gets its own sentence, never the server's words.
      const code = err instanceof LumoAuthError ? err.code : undefined;
      if (code !== undefined && Object.hasOwn(CREATE_REFUSAL_TEXT, code)) return unavailable(code, CREATE_REFUSAL_TEXT[code]!);
      return unavailable('error', cut(String((err as Error)?.message ?? 'the request failed'), 300));
    }
    // The next three answers belong to a request that names a user. This plugin sends none; the code stays for a server that still gives them.
    if (created.kind === 'email_fallback_sent') return unavailable('email_fallback_sent', 'no approval channel reached the owner (an e-mail was sent instead)');
    if (created.kind === 'no_enrolled_device') return unavailable('no_enrolled_device', 'the owner has no LumoAuth app enrolled and no approval channel is set up');
    if (created.kind === 'delegation_not_permitted') return unavailable('delegation_not_permitted', 'this agent may not act on behalf of the owner');
    if (config.approvals === 'auto' && reachedOnlyInbox(created.delivery)) {
      // Nobody was notified. `auto` asks in OpenClaw now, and does not ask LumoAuth again for one hour.
      // The request that exists is left to expire: nothing redeems it, so an answer to it runs nothing.
      this.inboxOnlyUntil = this.now() + INBOX_ONLY_PAUSE_MS;
      return unavailable(INBOX_ONLY_CODE, INBOX_ONLY_TEXT);
    }
    const token = created.approvalToken!;
    const where = approvalWhere(created.delivery);
    const pending: PendingApproval = { since: rfc3339(this.now()), tool: cut(base.tool, 80), capability: c.capability, where, ...(created.approvalUrl ? { url: created.approvalUrl } : {}) };
    this.pendingApprovals.add(pending);
    this.lastApprovalProblem = null;
    this.logger.info(`LumoAuth Guard: waiting for approval ${where} (${pending.tool}, ${c.capability})${pending.url ? `. The owner answers at ${pending.url}` : ''}`);
    this.writeStatusFile();
    try {
      const expiresAt = created.expiresAt ? Date.parse(created.expiresAt) : NaN;
      const stopAt = Number.isFinite(expiresAt) ? Math.min(deadline, expiresAt + 2_000) : deadline;
      const sleep = this.opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
      let errors = 0;
      while (this.now() < stopAt) {
        await sleep(PUSH_POLL_MS);
        let status: string;
        try {
          status = await st.client.approvalStatus(token);
          errors = 0;
        } catch {
          if (++errors >= 5) return { kind: 'expired', where };
          continue;
        }
        // Outside the poll's own error handling: the redemption is tried once, and its failure ends the call.
        if (status === 'approved') {
          // An approval is not used for a call that the Guard stops now.
          return (await recheck()) ?? (await this.redeemApproved(st, token, bound, binding.unchanged));
        }
        if (status === 'denied') return { kind: 'refused' };
        if (status === 'expired') return { kind: 'expired', where };
      }
      return { kind: 'expired', where };
    } finally {
      this.pendingApprovals.delete(pending);
      this.writeStatusFile();
    }
  }

  /**
   * SPEC §11.7: after the status `approved` and before the call runs, use the
   * approval for this exact call. Only `redeemed: true` gives `approved`;
   * every other answer and every failure of the request stops the call.
   */
  private async redeemApproved(st: LoadedState, token: string, bound: BoundCall, unchanged: () => boolean): Promise<PushOutcome> {
    const changed: PushOutcome = { kind: 'stopped', code: 'call_changed', text: BINDING_REASON_TEXT.call_changed };
    // The call that the host holds now must be the call that the person saw.
    if (!unchanged()) return changed;
    const notReleased = (detail: string, why: string): PushOutcome => ({
      kind: 'stopped',
      code: 'call_changed',
      detail,
      text: `The owner approved this call, but LumoAuth did not release the approval for it: ${why} (${detail})`,
    });
    let result;
    try {
      result = await st.client.redeemApproval(token, bound.callSha256);
    } catch (err) {
      // The use may or may not be recorded. The call does not run.
      // Only a network failure's own text goes to the model: it holds the host and a short reason.
      // Other messages can hold the approval token (in the path) or text from the server.
      const e = err instanceof LumoAuthError ? err : undefined;
      if (e?.kind === 'network') return notReleased('unreachable', cut(e.message, 200));
      if (e?.kind === 'auth') return notReleased('not_authorized', "LumoAuth did not accept the agent's token");
      this.logger.warn(`LumoAuth Guard: the redemption request failed: ${cut(String((err as Error)?.message ?? err), 200).replaceAll(token, '[token]')}`);
      return notReleased('request_failed', 'the request to LumoAuth failed');
    }
    if (result.redeemed !== true) {
      if (result.kind === 'refused') {
        const why = Object.hasOwn(REDEEM_REFUSAL_TEXT, result.code) ? REDEEM_REFUSAL_TEXT[result.code]! : 'LumoAuth refused';
        return notReleased(result.code, `${why}, HTTP ${result.status}`);
      }
      if (result.kind === 'unsupported') {
        this.markRedeemUnsupported();
        return notReleased(REDEEM_UNSUPPORTED_CODE, `${REDEEM_UNSUPPORTED_TEXT}, HTTP ${result.status}`);
      }
      return notReleased('invalid_answer', `LumoAuth did not answer with a redemption, HTTP ${result.status}`);
    }
    // Last step before the call runs: the arguments may have changed while LumoAuth answered.
    if (!unchanged()) return changed;
    return { kind: 'approved' };
  }

  /** The LumoAuth deployment has no redeem route: say it once, and stop asking for approvals there. */
  private markRedeemUnsupported(): void {
    this.redeemUnsupported = true;
    this.approvalBindingIssue = REDEEM_UNSUPPORTED_NOTICE;
    if (!this.saidRedeemUnsupported) {
      this.saidRedeemUnsupported = true;
      this.logger.warn(`LumoAuth Guard: ${REDEEM_UNSUPPORTED_NOTICE}`);
    }
    this.writeStatusFile();
  }

  // -------------------------------------------------------------------------
  // after_tool_call, usage

  /** The after_tool_call hook (fire-and-forget): completes the receipt. */
  afterToolCall(event: AfterToolCallEvent, ctx: ToolHookContext = {}): void {
    try {
      const id = event?.toolCallId ?? ctx.toolCallId;
      let key: string | undefined = typeof id === 'string' && id ? `id:${id}` : undefined;
      if (!key) {
        const fk = fallbackKey(event?.runId ?? ctx.runId, sessionKey(ctx, event as BeforeToolCallEvent), String(event?.toolName ?? ctx.toolName ?? ''));
        key = this.pendingFallback.get(fk)?.shift();
      }
      if (!key) return;
      // An inner call that ran under its dispatch_action decision completes that receipt.
      const alias = this.callAliases.get(key);
      if (alias) {
        this.callAliases.delete(key);
        key = alias;
      }
      const fields: Partial<ToolCallReceipt> = { outcome: event?.error ? 'failed' : 'succeeded' };
      if (typeof event?.durationMs === 'number' && Number.isFinite(event.durationMs)) {
        fields.duration_ms = Math.max(0, Math.min(86_400_000, Math.round(event.durationMs)));
      }
      if (event?.error) fields.error_code = 'tool_error';
      this.receipts.complete(key, fields);
    } catch (err) {
      this.logger.warn(`LumoAuth Guard: after_tool_call: ${(err as Error).message}`);
    }
  }

  /**
   * llm_output (only registered when conversation access is allowed): model
   * tokens for §7.6. Nothing is counted while `reportUsage` is off (§3.1).
   */
  onLlmOutput(event: LlmOutputEvent): void {
    try {
      if (this.loadState()?.config.reportUsage !== true) {
        this.usageTokens = 0;
        return;
      }
      const total = event?.usage?.total;
      if (typeof total === 'number' && Number.isFinite(total) && total > 0) this.usageTokens += Math.round(total);
    } catch (err) {
      this.logger.warn(`LumoAuth Guard: llm_output: ${(err as Error).message}`);
    }
  }

  async flushUsage(): Promise<void> {
    if (this.usageTokens <= 0) return;
    const st = this.loadState();
    if (!st) return;
    // SPEC §3.1, §7.6: usage is sent only when the owner turned it on.
    if (st.config.reportUsage !== true) {
      this.usageTokens = 0;
      return;
    }
    const tokens = Math.min(this.usageTokens, 100_000_000);
    this.usageTokens -= tokens;
    try {
      await st.client.reportUsage(tokens);
    } catch (err) {
      if ((err as LumoAuthError).transient) this.usageTokens += tokens;
    }
  }

  // -------------------------------------------------------------------------
  // status

  statusSummary(): Record<string, unknown> {
    const st = this.state;
    const snap = this.snapshots.snapshot;
    return {
      updatedAt: rfc3339(this.now()),
      pid: process.pid,
      setUp: st !== null,
      setupError: this.stateError ?? null,
      locked: this.home.readLock(),
      agentId: st?.config.agentId ?? null,
      snapshot: snap
        ? { status: snap.status, fetchedAt: rfc3339(snap.fetchedAtMs), capabilities: snap.capabilities.length }
        : null,
      lastError: this.snapshots.lastError ? { at: rfc3339(this.snapshots.lastError.atMs), kind: this.snapshots.lastError.kind, message: this.snapshots.lastError.message } : null,
      serverModeIssue: this.serverModeIssue,
      approvalBindingIssue: this.approvalBindingIssue,
      lastApprovalProblem: this.lastApprovalProblem,
      receipts: this.receipts.snapshot(),
      taintedSessions: this.taint.taintedSessions(this.now()),
      waitingForApproval: [...this.pendingApprovals].map((p) => ({ ...p, text: `Waiting for approval ${p.where}` })),
      rememberedApprovals: this.remembered.size,
      recent: this.recent.slice(0, RECENT_MAX),
    };
  }

  writeStatusFile(): void {
    if (!this.state) return;
    try {
      this.home.writeSecure(this.home.statusPath, `${JSON.stringify(this.statusSummary(), null, 2)}\n`);
      this.lastStatusWrite = this.now();
    } catch {
      // Best effort: status is informational.
    }
  }
}

function safePackageRoot(): string | undefined {
  try {
    return packageRoot();
  } catch {
    return undefined;
  }
}

/** The tool name exactly as the host gives it (never shortened, never cleaned); `ctx.toolName` when the event has none. */
function hostToolName(event: BeforeToolCallEvent | undefined, ctx: ToolHookContext | undefined): string {
  return typeof event?.toolName === 'string' && event.toolName ? event.toolName : String(ctx?.toolName ?? 'unknown');
}

function safeToolName(event: BeforeToolCallEvent | undefined): string {
  return typeof event?.toolName === 'string' ? cut(event.toolName, 80) : 'a tool call';
}

export function sessionKey(ctx: ToolHookContext | undefined, event?: { runId?: string } | undefined): string {
  return ctx?.sessionKey || ctx?.sessionId || (ctx?.runId ? `run:${ctx.runId}` : event?.runId ? `run:${event.runId}` : 'global');
}

function fallbackKey(runId: string | undefined, session: string, toolName: string): string {
  return `${runId ?? session}\u0000${toolName}`;
}

/** RFC 3339 UTC with seconds precision (what the receipt endpoint documents). */
export function rfc3339(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
}

export function classLabel(cls: string | undefined): string {
  switch (cls) {
    case 'guard':
      return "the Guard's own files";
    case 'hostConfig':
      return "OpenClaw's configuration, credentials or plugin files";
    case 'hostSkills':
      return "OpenClaw's installed skills (only the owner changes them)";
    case 'hostState':
      return "OpenClaw's internal state";
    case 'secrets':
      return 'a credential store (SSH, cloud, registry or browser secrets)';
    case 'secretFile':
      return 'a secret file (.env, key or certificate)';
    case 'persistence':
      return 'a file that can run code later';
    case 'command':
      return 'an OpenClaw admin command, a change to OpenClaw or its plugins, or stopping OpenClaw';
    case 'tool':
      return 'managing OpenClaw plugins or the gateway';
    default:
      return 'a protected resource';
  }
}
