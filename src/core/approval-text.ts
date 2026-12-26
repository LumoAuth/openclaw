import type { Risk } from './catalog.ts';
import { splitWords } from './mcp-risk.ts';

export type Impact = 'low' | 'medium' | 'high' | 'critical';
export type Severity = 'info' | 'warning' | 'critical';

export const TITLE_MAX = 80;
export const DESCRIPTION_MAX = 480;
const VALUE_MAX = 80;
const COMMAND_MAX = 240;
const MAX_ARG_LINES = 5;
const NAME_MAX = 80;
const WHY_MAX = 160;
/** How much of the value of an argument named `key` is shown. */
const KEY_LIMIT = 16;
/** A word of a name that holds one of these makes the name a secret one. */
const SECRET_PARTS = ['password', 'passwd', 'passphrase', 'secret', 'cookie', 'credential'];
/** Words that start with `auth` and state who wrote something. */
const AUTHOR = /^(?:co)?author(?:s|ed|ing|ship|ity|ities)?$/;
/** `token_account`, `token_count`: the word after `token` states something about it, and is not the token. */
const TOKEN_FACTS = new Set(['account', 'address', 'budget', 'count', 'limit', 'mint', 'name', 'symbol', 'type']);
/** Arguments that say who gets something, how much or where. They are shown before the others (SPEC §6.4). */
const FIRST_NAMES = new Set([
  'to', 'recipient', 'recipients', 'cc', 'bcc', 'amount', 'currency', 'account', 'destination', 'url', 'host', 'path', 'file_path',
]);
export const HIDDEN = '[hidden]';

// SPEC §6.4 step 3: secrets inside a value's text, in this order (case-insensitive, ASCII classes).
// The same patterns are in every Guard; vectors/approval-text.json checks them.
const NAME_WORDS = '(?:password|passwd|secret|token|key|auth|cookie|credential)';
const WS = '[ \\t\\r\\n]';
/** Text that a shell runs or expands. A value that holds it is never hidden: a person must see what runs. */
const SUBSTITUTION = /\$\(|\$\{|`|[<>]\(/;
/** What ends the value of a secret in a command: a blank, or a character with which a shell starts something else. */
const VALUE_END = ' \\t\\r\\n;|&<>()';
const PEM_BREAK = '(?:[ \\t\\r\\n]|\\\\[nr])';
const PEM_LINE =
  '(?:[A-Za-z0-9+/]{40,}={0,2}|(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z0-9])[A-Za-z0-9+][A-Za-z0-9+/]*={0,2}' +
  `(?=${PEM_BREAK}|["']|-----|$)|(?:Proc-Type|DEK-Info): [A-Za-z0-9,-]+)`;

type Hide = readonly [RegExp, (match: string, ...groups: string[]) => string];
/** Hide with `replacement`, but leave a match alone that holds a command. */
const unlessCommand =
  (replacement: (...groups: string[]) => string) =>
  (match: string, ...groups: string[]): string =>
    SUBSTITUTION.test(match) ? match : replacement(...groups);

// The two patterns with a name start at the start of a word and look for its end first: a long word is read once.
const SECRET_PATTERNS: readonly Hide[] = [
  // A key without its end line: only what has the form of key text is hidden, never the command after it.
  [
    new RegExp(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:${PEM_BREAK}+${PEM_LINE})*(?:${PEM_BREAK}*-----END [A-Z ]*PRIVATE KEY-----)?`, 'g'),
    () => HIDDEN,
  ],
  [
    /\b(?:sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)/gi,
    () => HIDDEN,
  ],
  [new RegExp(`\\b(Bearer|Basic)${WS}+[A-Za-z0-9._~+/=-]+`, 'gi'), (_match, scheme) => `${scheme} [hidden]`],
  [new RegExp('(://[^/ \\t\\r\\n:@]+):[^/ \\t\\r\\n@;|<>]+@', 'gi'), unlessCommand((lead) => `${lead}:[hidden]@`)],
  [new RegExp(`(${WS}(?:-u|--user)(?:${WS}+|=)[^${VALUE_END}:]+):[^${VALUE_END}]+\\(?`, 'gi'), unlessCommand((lead) => `${lead}:[hidden]`)],
  [
    new RegExp(`(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]+${WS})(--?([A-Za-z0-9_-]*${NAME_WORDS}[A-Za-z0-9_-]*))${WS}+(?:"[^"]*"|'[^']*'|[^${VALUE_END}"'-][^${VALUE_END}]*\\(?)`, 'gi'),
    (match, flag, name) => (SUBSTITUTION.test(match) || !isHiddenName(name) ? match : `${flag} [hidden]`),
  ],
  [
    new RegExp(
      `(?<![A-Za-z0-9_.-])(?=[A-Za-z0-9_.-]+["']?${WS}*[:=])([A-Za-z0-9_.-]*${NAME_WORDS}[A-Za-z0-9_.-]*)(["']?${WS}*[:=]${WS}*["']?)(?!(?:Bearer|Basic)${WS})([^"',}${VALUE_END}]+\\(?)`,
      'gi',
    ),
    (match, name, sign, value) => (SUBSTITUTION.test(value) || !isHiddenName(name) ? match : `${name}${sign}[hidden]${value.endsWith('(') ? '(' : ''}`),
  ],
];

/**
 * Whether a name says that its value is a secret (SPEC §6.4). The name is read
 * word by word, so `author` and `keywords` are not secret names.
 */
export function isHiddenName(name: string): boolean {
  const words = splitWords(name);
  return words.some((word, index) => {
    if (SECRET_PARTS.some((part) => word.includes(part))) return true;
    if (word.endsWith('token') || word.endsWith('tokens')) return !TOKEN_FACTS.has(words[index + 1] ?? '');
    if (word.endsWith('key') || word.endsWith('keys')) return true;
    return word.includes('auth') && !AUTHOR.test(word);
  });
}

/** SPEC §6.4 step 3: hide secrets inside a value's text. */
export function hideSecrets(text: string): string {
  let out = text;
  for (const [pattern, replacement] of SECRET_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

/** The value of a secret name as it is shown, or null when nothing of it needs hiding. */
function hiddenValue(name: string, value: unknown): string | null {
  if (!isHiddenName(name) || value === null || typeof value === 'number' || typeof value === 'boolean') return null;
  if (typeof value !== 'string') return HIDDEN;
  if (SUBSTITUTION.test(value)) return null; // a person must see what a shell would run
  if (!/^keys?$/i.test(name)) return HIDDEN;
  // `key` alone is often the name of an object or a row: its start is shown.
  const shown = hideSecrets(value);
  const characters = Array.from(shown);
  if (characters.length <= KEY_LIMIT) return shown;
  return `${characters.slice(0, KEY_LIMIT).join('')}… (${characters.length} characters)`;
}

/** SPEC §6.4 step 2: members with a secret name, at any depth, are hidden. */
function hideSecretMembers(v: unknown, depth = 0): unknown {
  if (v === null || typeof v !== 'object') return v;
  if (depth > 64) return HIDDEN;
  if (Array.isArray(v)) return v.map((x) => hideSecretMembers(x, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    out[k] = hiddenValue(k, x) ?? hideSecretMembers(x, depth + 1);
  }
  return out;
}

export interface ApprovalText {
  title: string;
  description: string;
  impact: Impact;
  severity: Severity;
}

export function impactFor(risk: Risk): Impact {
  switch (risk) {
    case 'read':
      return 'low';
    case 'write':
      return 'medium';
    case 'execute':
    case 'external':
      return 'high';
    default:
      return 'critical';
  }
}

export function severityFor(risk: Risk, hardRule: boolean): Severity {
  if (hardRule) return 'critical';
  if (risk === 'read' || risk === 'write') return 'info';
  if (risk === 'execute' || risk === 'external') return 'warning';
  return 'critical';
}

/** Cut to `max` code points: the first max-1 and '…'. */
export function cut(text: string, max: number): string {
  const cps = Array.from(text);
  if (cps.length <= max) return text;
  return `${cps.slice(0, max - 1).join('')}…`;
}

/**
 * Make model-chosen text safe to show a person: newlines become '⏎', and
 * other control characters, bidirectional overrides and zero-width
 * characters become U+FFFD (they could hide or reorder what is shown).
 */
export function displayText(text: string): string {
  return text.replace(/\r\n|\r|\n/g, '⏎').replace(UNSAFE_CHARS, '�').replace(/\t/g, ' ');
}

// Built from a string: a regex literal holding U+2028 does not survive every
// TypeScript-to-JavaScript step (Node's type stripping turns it into a line break).
const UNSAFE_CHARS = new RegExp(
  '[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u061C\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u2069\\uFEFF]',
  'g',
);

function compareCodePoints(a: string, b: string): number {
  const ai = a[Symbol.iterator]();
  const bi = b[Symbol.iterator]();
  for (;;) {
    const x = ai.next();
    const y = bi.next();
    if (x.done) return y.done ? 0 : -1;
    if (y.done) return 1;
    const d = x.value.codePointAt(0)! - y.value.codePointAt(0)!;
    if (d !== 0) return d;
  }
}

function valueText(v: unknown): string {
  if (typeof v === 'string') return v;
  try {
    const s = JSON.stringify(hideSecretMembers(v));
    return s === undefined ? String(v) : s;
  } catch {
    return '[unprintable]';
  }
}

export interface ApprovalTextInput {
  classification: { tool: string; capability: string; risk: Risk; server?: string | null; mcpTool?: string | null };
  args: Record<string, unknown>;
  /** Names of the tool's command arguments (catalog commandArgs). */
  commandArgs?: readonly string[] | undefined;
  why: string;
  hardRule?: boolean;
}

/** SPEC §6.4: title and description, built only from the classification and the arguments. */
export function approvalText(input: ApprovalTextInput): ApprovalText {
  const c = input.classification;
  const title =
    c.server && c.mcpTool ? `Allow ${displayText(c.mcpTool)} on ${displayText(c.server)}?` : `Allow ${displayText(c.tool)}?`;

  const header = [`Why: ${cut(input.why, WHY_MAX)}`, `Capability: ${c.capability}`, `Risk: ${c.risk}`];
  const ranked = rankedLines(input);
  // The text names every argument that it leaves out, so a line that does not fit is counted, not cut away.
  let count = Math.min(ranked.length, MAX_ARG_LINES - (ranked.length > MAX_ARG_LINES ? 1 : 0));
  let body = approvalArgumentLines(input);
  const size = (parts: string[]): number => Array.from(parts.join('\n')).length;
  while (count > 1 && size([...header, ...body]) > DESCRIPTION_MAX) body = shownLines(ranked, --count);
  const excess = size([...header, ...body]) - DESCRIPTION_MAX;
  if (excess > 0 && body.length > 0) body = [cut(body[0]!, Math.max(1, Array.from(body[0]!).length - excess)), ...body.slice(1)];

  return {
    title: cut(title, TITLE_MAX),
    description: cut([...header, ...body].join('\n'), DESCRIPTION_MAX),
    impact: impactFor(c.risk),
    severity: severityFor(c.risk, input.hardRule === true),
  };
}

interface Line {
  name: string;
  line: string;
  command: boolean;
}

type ArgumentInput = Pick<ApprovalTextInput, 'args' | 'commandArgs'>;

/** Every argument, the most important first: command arguments, then who, how much and where, then the rest by name. */
function rankedLines(input: ArgumentInput): Line[] {
  const args = input.args ?? {};
  const names = Object.keys(args).filter((n) => args[n] !== undefined);
  const commandNames = (input.commandArgs ?? []).filter((n) => names.includes(n));
  const rank = (name: string): number => (FIRST_NAMES.has(name.toLowerCase()) ? 0 : 1);
  const others = names.filter((n) => !commandNames.includes(n)).sort((a, b) => rank(a) - rank(b) || compareCodePoints(a, b));
  return [...commandNames, ...others].map((name, index) => {
    const command = commandNames.includes(name);
    if (index >= MAX_ARG_LINES) return { name, command, line: '' }; // counted, never shown
    // A command is always shown: only the secrets inside it are hidden.
    const text = (command ? null : hiddenValue(name, args[name])) ?? hideSecrets(valueText(args[name]));
    return { name, command, line: `${cut(displayText(name), NAME_MAX)}: ${cut(displayText(text), command ? COMMAND_MAX : VALUE_MAX)}` };
  });
}

/** The first `count` lines by rank, in the order that a person reads them, and the number that is left out. */
function shownLines(lines: readonly Line[], count: number): string[] {
  const chosen = lines.slice(0, count);
  const others = chosen.filter((x) => !x.command).sort((a, b) => compareCodePoints(a.name, b.name));
  const out = [...chosen.filter((x) => x.command), ...others].map((x) => x.line);
  const left = lines.length - chosen.length;
  if (left > 0) out.push(`Not shown: ${left} more ${left === 1 ? 'argument' : 'arguments'}`);
  return out;
}

/**
 * SPEC §6.4 argument lines: command arguments first (whole command, cut to
 * 240), then the others by name (cut to 80), secret values hidden. At most 5
 * lines: with more arguments, 4 are shown and the last line states how many
 * are not. Also sent as `meta.args` of a LumoAuth approval (§7.5).
 */
export function approvalArgumentLines(input: ArgumentInput): string[] {
  const lines = rankedLines(input);
  return shownLines(lines, lines.length > MAX_ARG_LINES ? MAX_ARG_LINES - 1 : lines.length);
}
