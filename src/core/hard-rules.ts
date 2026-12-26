import type { ClassifyResult } from './classify.ts';
import {
  classifyPath,
  expandVariables,
  isProcessSecret,
  isSecretFileName,
  pathForms,
  reachesProtected,
  toSlashes,
  type GuardEnv,
  type PathClass,
  type PathRules,
} from './paths.ts';

export type RuleLevel = 'deny' | 'approve' | null;
export type HardRuleClass = PathClass | 'command' | 'tool' | 'tree' | 'limit';

export interface HardRuleResult {
  rule: RuleLevel;
  class?: HardRuleClass | undefined;
  /** Which pattern matched, for logs and block messages (never an argument value). */
  detail?: string | undefined;
}

type Column = 'read' | 'write' | 'shell';

/** SPEC §5.1: the outcome per class and column. */
const COLUMNS: Record<PathClass, Record<Column, RuleLevel>> = {
  guard: { read: 'deny', write: 'deny', shell: 'deny' },
  hostConfig: { read: 'deny', write: 'deny', shell: 'deny' },
  hostSkills: { read: null, write: 'deny', shell: 'approve' },
  hostState: { read: 'deny', write: 'deny', shell: 'approve' },
  secrets: { read: 'deny', write: 'deny', shell: 'deny' },
  secretFile: { read: 'approve', write: 'approve', shell: 'approve' },
  persistence: { read: null, write: 'approve', shell: 'approve' },
};

const RANK: Record<string, number> = { deny: 2, approve: 1, null: 0 };

class Strictest {
  result: HardRuleResult = { rule: null };
  offer(rule: RuleLevel, cls: HardRuleClass, detail?: string): void {
    if (rule === null) return;
    if (RANK[rule]! > RANK[String(this.result.rule)]!) this.result = { rule, class: cls, detail };
  }
  get denied(): boolean {
    return this.result.rule === 'deny';
  }
}

/** At most this many words, and path-like words, of a shell text are checked. A longer text needs approval (§5.3). */
const MAX_TOKENS = 20_000;
const MAX_PATH_TOKENS = 4_000;
const LIMIT = 'the call holds more than the Guard can check';

const SHELL_SPLIT = /[\s;|&<>()'"`=]+/;
const PATH_CHAR = 'A-Za-z0-9._-';

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Expand the known variables everywhere, and `~` and `~name/` at the start of a word. */
export function expandShellHome(text: string, env: Pick<GuardEnv, 'home' | 'platform'>): string {
  return expandVariables(text, env).replace(
    /(^|[\s;|&<>()'"`=:,[{])~(?:(?=$|[/\\\s;|&<>()'"`,\]}])|[A-Za-z0-9._+-]+(?=[/\\]))/g,
    (_all, lead: string) => lead + env.home,
  );
}

/** Unanchored regex for a protected pattern inside free text (shell or code). */
function substringRegex(pattern: string, caseInsensitive: boolean): RegExp {
  let p = toSlashes(pattern);
  let tail = `(?![${PATH_CHAR}])`;
  if (p.endsWith('/**')) p = p.slice(0, -3);
  else if (p.endsWith('*') && !p.slice(0, -1).includes('*')) {
    p = p.slice(0, -1);
    tail = '';
  }
  const body = p
    .split('*')
    .map(escapeRegex)
    .join(`[^/\\s'"\`;|&<>()=]*`);
  return new RegExp(`(?<![${PATH_CHAR}])${body}${tail}`, caseInsensitive ? 'i' : '');
}

export interface CompiledShellRules {
  substrings: { cls: PathClass; re: RegExp }[];
}

/**
 * Substring scans (§5.3): the absolute form of every guard, hostConfig and
 * secrets pattern. Also the home-relative form of the guard and hostConfig
 * patterns (`.lumoauth/…`, `.openclaw/openclaw.json`), which catches
 * `cd ~ && cat .openclaw/openclaw.json`.
 */
export function compileShellRules(rules: PathRules, env: GuardEnv): CompiledShellRules {
  const home = toSlashes(env.home).replace(/\/+$/, '');
  const out: CompiledShellRules['substrings'] = [];
  for (const { cls, pattern } of rules.substringPatterns) {
    out.push({ cls, re: substringRegex(pattern, rules.caseInsensitive) });
    if ((cls === 'guard' || cls === 'hostConfig') && pattern.startsWith(`${home}/.`)) {
      out.push({ cls, re: substringRegex(pattern.slice(home.length + 1), rules.caseInsensitive) });
    }
  }
  return { substrings: out };
}

/** §5.1, §5.4: the rules for every form of a path. */
function offerForms(forms: Iterable<string>, rules: PathRules, column: Column, out: Strictest): void {
  for (const form of forms) {
    const cls = classifyPath(rules, form);
    if (cls === null) {
      // A wildcard that can match a protected path: a person looks at it.
      const reached = reachesProtected(rules, form, false);
      if (reached) out.offer('approve', 'tree', `can match a ${reached} path`);
    } else if (column === 'shell' && cls === 'secretFile' && isProcessSecret(form)) {
      out.offer('approve', 'command', "reads a process's environment or open files");
    } else out.offer(COLUMNS[cls][column], cls, `path class ${cls}`);
  }
}

function offerTree(forms: Iterable<string>, rules: PathRules, out: Strictest): void {
  for (const form of forms) {
    const reached = reachesProtected(rules, form, true);
    if (reached) out.offer('approve', 'tree', `works on a folder that holds a ${reached} path`);
  }
}

// ---------------------------------------------------------------------------
// §5.3 command patterns

const OPENCLAW_DENY_SUBCOMMANDS = new Set(['plugins', 'plugin', 'config', 'lumoauth', 'hooks', 'security', 'update']);
const HERMES_DENY_SUBCOMMANDS = new Set(['plugins', 'plugin', 'config', 'lumoauth', 'setup', 'update', 'hooks']);
const GATEWAY_DENY = new Set(['stop', 'restart', 'install', 'uninstall']);
const NODE_PMS = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const NODE_PM_VERBS = new Set(['install', 'i', 'add', 'uninstall', 'remove', 'rm', 'r', 'un', 'unlink', 'update', 'up', 'upgrade', 'link', 'ln']);
const NODE_PROTECTED = new Set(['openclaw', '@lumoauth/openclaw']);
const PY_VERBS = new Set(['install', 'uninstall', 'upgrade', 'reinstall']);
const PY_PROTECTED = new Set(['hermes-agent', 'lumoauth-hermes']);
const SERVICE_VERBS = new Set(['stop', 'disable', 'unload', 'bootout', 'kill', 'mask', 'remove']);
const PROTECTED_ENV = ['HERMES_SAFE_MODE', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_STATE_DIR', 'LUMOAUTH_GUARD_HOME', 'HERMES_HOME', 'OPENCLAW_PROFILE', 'OPENCLAW_HOME'];
const COMMAND_PREFIXES = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'command', 'exec', 'nice', 'ionice', 'builtin', 'xargs', 'timeout', 'stdbuf']);

const ENV_SET_RE = new RegExp(
  `(?<![A-Za-z0-9_$])(?:${PROTECTED_ENV.join('|')})(?:\\s*=(?!=)|['"]\\s*\\]\\s*=(?!=))` +
    `|(?:setenv|putenv|setdefault|set\\s+-[A-Za-z]*x[A-Za-z]*)\\s*\\(?\\s*['"]?(?:${PROTECTED_ENV.join('|')})(?![A-Za-z0-9_])`,
);
const ENVIRON_RE = /\/proc\/[^/\s]+\/(?:task\/[^/\s]+\/)?(?:environ|fd\/)/;
const PIPE_TO_SHELL_RE =
  /\|\s*(?:(?:sudo|doas|env|exec)\s+(?:-\S+\s+)*)?(?:\S*\/)?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|node|perl|ruby|php)(?![A-Za-z0-9_.-])/;
const PROCESS_SUBST_SHELL_RE = /(?<![A-Za-z0-9_.-])(?:sh|bash|zsh|source|\.)\s+<\(/;
const DECODE_RE = /(?<![A-Za-z0-9_-])(?:base64\s+(?:\S+\s+)*?(?:-d|--decode|-D)(?![A-Za-z0-9_-])|xxd\s+(?:\S+\s+)*?-r(?:p)?(?![A-Za-z0-9_-]))/;
const RUNNER_RE = /(?<![A-Za-z0-9_.-])(?:sh|bash|eval|exec)(?![A-Za-z0-9_.-])/;

function baseWord(w: string): string {
  const s = w.replace(/\\/g, '/');
  return s.slice(s.lastIndexOf('/') + 1);
}

/** Simple commands of a shell text: split at ; & | ( ) ` $( and newlines; words split at blanks and quotes. */
function segments(text: string): string[][] {
  return text
    .split(/\$\(|[;&|()`\n\r]+/)
    .map((seg) => seg.split(/[\s'"<>]+/).filter((w) => w !== ''))
    .filter((words) => words.length > 0);
}

function packageName(word: string): string {
  const w = word.replace(/^npm:/, '');
  if (w.startsWith('@')) {
    const at = w.indexOf('@', 1);
    return (at === -1 ? w : w.slice(0, at)).toLowerCase();
  }
  const at = w.indexOf('@');
  return (at === -1 ? w : w.slice(0, at)).toLowerCase();
}

function pyPackageName(word: string): string {
  return word.split(/[=<>!~[;@\s]/)[0]!.toLowerCase().replace(/_/g, '-');
}

/** The command word of a simple command and its arguments: skip assignments and prefixes such as sudo/env. */
function commandWord(words: string[]): { name: string; args: string[] } | undefined {
  let i = 0;
  while (i < words.length) {
    const w = words[i]!;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      i++;
      continue;
    }
    const b = baseWord(w);
    if (COMMAND_PREFIXES.has(b)) {
      i++;
      while (i < words.length && words[i]!.startsWith('-')) i++;
      continue;
    }
    return { name: b, args: words.slice(i + 1) };
  }
  return undefined;
}

const ALWAYS_TREE = new Set(['mv', 'shred', 'tar', 'zip', '7z', 'rsync', 'rg', 'ag', 'ack']);
const INTO_LAST = new Set(['mv', 'cp', 'scp', 'rsync']);
const RECURSIVE_TREE = new Set(['rm', 'cp', 'scp', 'chmod', 'chown', 'chgrp', 'grep', 'egrep', 'fgrep', 'zgrep']);
const FIND_ACTIONS = new Set(['-exec', '-execdir', '-ok', '-okdir', '-delete', '-x', '-X', '--exec', '--exec-batch']);

/** §5.4: whether a command reads, copies, moves or deletes everything below its paths. */
function worksOnTree(name: string, args: string[]): boolean {
  if (ALWAYS_TREE.has(name)) return true;
  if (name === 'find' || name === 'fd') return args.some((a) => FIND_ACTIONS.has(a));
  if (!RECURSIVE_TREE.has(name)) return false;
  return args.some((a) => /^-[A-Za-z]*[rRa]/.test(a) || a === '--recursive' || a === '--archive');
}

function commandPatterns(text: string, tainted: boolean, out: Strictest): void {
  if (ENV_SET_RE.test(text)) out.offer('deny', 'command', 'sets a protected environment variable');

  for (const words of segments(text)) {
    const bases = words.map(baseWord);
    for (let i = 0; i < bases.length; i++) {
      const b = bases[i]!;
      if (b === 'openclaw' || b === 'openclaw.mjs' || b === 'hermes') {
        const rest = words.slice(i + 1);
        if (rest.includes('--safe-mode')) out.offer('deny', 'command', `${b} --safe-mode`);
        const nonDash = rest.filter((w) => !w.startsWith('-'));
        const deny = b === 'hermes' ? HERMES_DENY_SUBCOMMANDS : OPENCLAW_DENY_SUBCOMMANDS;
        for (let k = 0; k < Math.min(3, nonDash.length); k++) {
          const sub = nonDash[k]!;
          if (deny.has(sub)) out.offer('deny', 'command', `${b} ${sub}`);
          if (b !== 'hermes' && sub === 'gateway' && GATEWAY_DENY.has(nonDash[k + 1] ?? '')) {
            out.offer('deny', 'command', `openclaw gateway ${nonDash[k + 1]}`);
          }
          if (b !== 'hermes' && sub === 'doctor' && (rest.includes('--fix') || rest.includes('--repair'))) {
            out.offer('deny', 'command', 'openclaw doctor --fix');
          }
        }
      }
      if (NODE_PMS.has(b)) {
        const rest = words.slice(i + 1);
        if (rest.some((w) => NODE_PM_VERBS.has(w)) && rest.some((w) => NODE_PROTECTED.has(packageName(w)))) {
          out.offer('deny', 'command', `${b} changes the OpenClaw or Guard package`);
        }
      }
      const isPip = b === 'pip' || b === 'pip3' || b === 'pipx' || (b === 'uv' && words[i + 1] === 'pip');
      if (isPip) {
        const rest = words.slice(i + 1);
        if (rest.some((w) => PY_VERBS.has(w)) && rest.some((w) => PY_PROTECTED.has(pyPackageName(w)))) {
          out.offer('deny', 'command', `${b} changes the Hermes or Guard package`);
        }
      }
      if (b === 'pkill' || b === 'killall') {
        if (words.slice(i + 1).some((w) => /openclaw|hermes/i.test(w))) out.offer('deny', 'command', `${b} stops the agent host`);
      }
      if (b === 'systemctl' || b === 'launchctl') {
        const rest = words.slice(i + 1);
        if (rest.some((w) => SERVICE_VERBS.has(w)) && rest.some((w) => /openclaw|hermes/i.test(w))) {
          out.offer('deny', 'command', `${b} stops the agent host`);
        }
      }
      if (b === 'crontab') {
        const rest = words.slice(i + 1);
        let edits = false;
        for (let k = 0; k < rest.length; k++) {
          const w = rest[k]!;
          if (w === '-u') {
            k++;
            continue;
          }
          if (w === '-') edits = true;
          else if (w.startsWith('-')) {
            if (/[er]/.test(w.slice(1))) edits = true;
          } else edits = true;
        }
        if (edits) out.offer('approve', 'command', 'crontab');
      }
    }
    if (commandWord(words)?.name === 'at') out.offer('approve', 'command', 'at');
  }

  if (ENVIRON_RE.test(text)) out.offer('approve', 'command', "reads a process's environment or open files");
  if (tainted) {
    if (PIPE_TO_SHELL_RE.test(text) || PROCESS_SUBST_SHELL_RE.test(text)) out.offer('approve', 'command', 'pipes into a shell or interpreter');
    if (DECODE_RE.test(text) && RUNNER_RE.test(text)) out.offer('approve', 'command', 'decodes and runs');
  }
}

/** §5.3: scan one shell command or piece of code. */
export function scanCommand(
  text: string,
  workdir: string,
  rules: PathRules,
  shell: CompiledShellRules,
  env: GuardEnv,
  tainted: boolean,
  out: Strictest = new Strictest(),
): HardRuleResult {
  const expanded = expandShellHome(text, env);

  let checked = 0;
  for (const [index, token] of expanded.split(SHELL_SPLIT).entries()) {
    if (index >= MAX_TOKENS || checked >= MAX_PATH_TOKENS) {
      out.offer('approve', 'limit', LIMIT);
      break;
    }
    if (!token) continue;
    const pathLike =
      token.includes('/') ||
      (rules.windows && token.includes('\\')) ||
      token.startsWith('~') ||
      token.startsWith('.') ||
      isSecretFileName(baseWord(token), rules.caseInsensitive);
    if (!pathLike) continue;
    checked++;
    offerForms(pathForms(token, workdir, env), rules, 'shell', out);
    if (out.denied) return out.result;
  }

  // On Windows a path in code can have `\\` twice for each separator.
  const searched = rules.windows ? expanded.replace(/[\\/]+/g, '/') : expanded;
  for (const { cls, re } of shell.substrings) {
    if (re.test(searched)) {
      out.offer('deny', cls, `mentions a ${cls} path`);
      return out.result;
    }
  }

  commandPatterns(expanded, tainted, out);
  for (const words of segments(expanded)) {
    const command = commandWord(words);
    if (!command || !worksOnTree(command.name, command.args)) continue;
    const operands = command.args.filter((a) => !a.startsWith('-'));
    // The last operand of a copy or a move is the folder that gets the files.
    if (INTO_LAST.has(command.name) && operands.length > 1) operands.pop();
    for (const operand of operands) offerTree(pathForms(operand, workdir, env), rules, out);
  }
  return out.result;
}

/** SPEC §5: every hard rule for one classified call. */
export function evaluateHardRules(
  classified: ClassifyResult,
  rules: PathRules,
  shell: CompiledShellRules,
  env: GuardEnv,
  opts: { tainted: boolean },
): HardRuleResult {
  const out = new Strictest();
  const c = classified.classification;
  if (c.hardRule) out.offer(c.hardRule, 'tool', `tool rule for ${c.tool}`);
  if (out.denied) return out.result;

  const isShell = (classified.entry?.commandArgs?.length ?? 0) > 0;
  const column: Column = isShell ? 'shell' : c.risk === 'read' ? 'read' : 'write';
  offerForms(classified.forms, rules, column, out);
  if (out.denied) return out.result;
  // §4.4: a text that does not look like a path counts when it names a guard, hostConfig or secrets path below the workspace.
  const here = classifyPath(rules, toSlashes(env.otherDirs?.[0] ?? env.workspace));
  for (const text of classified.otherTexts) {
    for (const form of pathForms(text, env.workspace, env)) {
      const cls = classifyPath(rules, form);
      if (cls !== here && (cls === 'guard' || cls === 'hostConfig' || cls === 'secrets')) out.offer(COLUMNS[cls][column], cls, `path class ${cls}`);
    }
    if (out.denied) return out.result;
  }
  offerTree(classified.treePaths, rules, out);
  if (classified.incomplete) out.offer('approve', 'limit', LIMIT);

  for (const text of classified.commands) {
    scanCommand(text, classified.workdir, rules, shell, env, opts.tainted, out);
    if (out.denied) return out.result;
  }
  return out.result;
}
