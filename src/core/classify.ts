import { sanitizeName } from './capability.ts';
import { findCatalogTool, loadContract, type CatalogTool, type HostCatalog, type McpVerbs, type Risk } from './catalog.ts';
import { mcpRisk, splitWords } from './mcp-risk.ts';
import { cleanPath, pathForms, resolvePath, type GuardEnv } from './paths.ts';

/** SPEC §4: what a tool call is, for the rules. */
export interface Classification {
  /** Host tool name after the catalog's aliases. */
  tool: string;
  capability: string;
  risk: Risk;
  ingestsUntrusted: boolean;
  persistsInstructions: boolean;
  egress: boolean;
  /** SPEC §4.2: false for MCP and unknown tools, so they count as reading private data. */
  publicResult: boolean;
  /** Absolute paths (lexical form) from pathArgs, patchArgs and derivedPaths. */
  paths: string[];
  /** First non-empty commandArgs value. */
  command: string | null;
  /** MCP server (sanitised) and the tool's own name, for MCP tools. */
  server: string | null;
  mcpTool: string | null;
  /** The catalog's tool rule (§5.2). */
  hardRule: 'deny' | 'approve' | null;
  /** The wrapper's name when the call came through a dispatcher tool (§4.1a). */
  dispatchedBy: string | null;
}

export interface ClassifyInput {
  toolName: string;
  params: Record<string, unknown>;
  derivedPaths?: readonly string[] | undefined;
}

export interface ClassifyResult {
  classification: Classification;
  /** The catalog entry, when the tool is a known built-in. */
  entry: CatalogTool | undefined;
  /** Every form of the paths, with symbolic links resolved (§4.4). */
  forms: string[];
  /** Forms of the paths below which the call works on everything (§5.4). */
  treePaths: string[];
  /** Other argument texts that can be read as a relative path (§4.4). */
  otherTexts: string[];
  /** The arguments hold more than the Guard reads (§4.4). */
  incomplete: boolean;
  /** Every commandArgs value (shell text / code) to scan. */
  commands: string[];
  /** Working directory for shell tokens: the tool's workdir/cwd argument, else the host's. */
  workdir: string;
  /** For a dispatched call: the tool name as the model gave it and the arguments that the tool gets. */
  dispatched?: { rawName: string; args: Record<string, unknown> } | undefined;
}

/** Names of arguments holding a working directory for shell and code tools. */
const WORKDIR_ARGS = ['workdir', 'cwd'];

/**
 * Paths named by a patch: `*** Add File:`, `*** Update File:`, `*** Delete
 * File:`, `*** Move to:` lines, and unified-diff `---`/`+++` headers (after
 * the `a/`/`b/` prefix; `/dev/null` ignored). In order, without duplicates.
 */
export function patchPaths(patch: string): string[] {
  const out: string[] = [];
  const add = (p: string) => {
    const t = p.trim();
    if (t && t !== '/dev/null' && !out.includes(t)) out.push(t);
  };
  for (const raw of patch.split(/\r?\n/)) {
    // OpenClaw removes blanks before it looks for a header.
    const m = /^\*\*\* (?:Add File|Update File|Delete File|Move to): (.*)$/s.exec(raw.trimStart());
    if (m) {
      add(m[1]!);
      continue;
    }
    const d = /^(?:---|\+\+\+) (.+)$/.exec(raw);
    if (d) {
      let p = d[1]!.split('\t')[0]!.trim();
      if (p === '/dev/null') continue;
      if (p.startsWith('a/') || p.startsWith('b/')) p = p.slice(2);
      add(p);
    }
  }
  return out;
}

/** At most this many texts and member names of the arguments are read (§4.4). A call with more needs approval. */
export const MAX_ARGUMENT_STRINGS = 20_000;
/** The arguments are read to this depth. */
export const MAX_ARGUMENT_DEPTH = 64;

/** Every text and every member name of the arguments, at any depth, and whether that is all of them. */
export function argumentStrings(params: unknown): { texts: string[]; complete: boolean } {
  const texts: string[] = [];
  let complete = true;
  const add = (text: string): void => {
    if (texts.length >= MAX_ARGUMENT_STRINGS) complete = false;
    else texts.push(text);
  };
  const walk = (v: unknown, depth: number): void => {
    if (!complete) return;
    if (typeof v === 'string') return add(v);
    if (!v || typeof v !== 'object') return;
    if (depth > MAX_ARGUMENT_DEPTH) {
      complete = false;
      return;
    }
    if (Array.isArray(v)) {
      for (const x of v) walk(x, depth + 1);
      return;
    }
    for (const [name, x] of Object.entries(v as Record<string, unknown>)) {
      add(name);
      walk(x, depth + 1);
    }
  };
  walk(params, 0);
  return { texts, complete };
}

/** §4.4: a text that starts like an absolute path, a path from the home directory or a `file:` address. */
function startsLikePath(text: string, windows: boolean): boolean {
  if (text === '~' || /^(?:\/|~\/|file:)/i.test(text)) return true;
  return windows && /^(?:[a-z]:[\\/]|\\|~\\|%[a-z]+%)/i.test(text);
}

/** An address with a scheme of its own (`https://…`), which names no file. */
const OTHER_SCHEME = /^(?!file:)[a-z][a-z0-9+.-]*:/i;

/** Arguments that name the folder a copy or a move writes into. */
const DESTINATIONS = new Set(['destination', 'dest', 'dst']);

function stringValues(v: unknown): string[] {
  if (typeof v === 'string') return v.trim() === '' ? [] : [v];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string' && x.trim() !== '');
  return [];
}

/** The paths in one argument: a text, a list of texts, or objects with members that are path arguments themselves. */
function pathValues(v: unknown, names: readonly string[]): string[] {
  const texts = stringValues(v);
  for (const item of Array.isArray(v) ? v : [v]) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue;
    for (const name of names) texts.push(...stringValues((item as Record<string, unknown>)[name]));
  }
  return texts;
}

/** A command as one text. A list of words is joined, and each item that is a command itself is scanned too (§5.3). */
function commandTexts(v: unknown): string[] {
  const items = stringValues(v);
  if (items.length < 2) return items;
  return [items.join(' '), ...items.filter((x) => /\s/.test(x.trim()))];
}

/** Split `<server>__<tool>` (after the host's MCP prefix). */
export function splitMcpName(catalog: HostCatalog, name: string): { server: string; tool: string } | null {
  const { separator, prefix } = catalog.mcp;
  if (prefix && !name.startsWith(prefix)) return null;
  const rest = name.slice(prefix.length);
  const idx = rest.indexOf(separator);
  if (idx <= 0 || idx + separator.length >= rest.length) return null;
  return { server: rest.slice(0, idx), tool: rest.slice(idx + separator.length) };
}

function toolHardRule(entry: CatalogTool | undefined, params: Record<string, unknown>): 'deny' | 'approve' | null {
  if (!entry) return null;
  if (entry.hardRule) return entry.hardRule;
  const rule = entry.hardRuleActions;
  if (!rule) return null;
  const raw = params[rule.argument];
  const action = typeof raw === 'string' ? raw.trim() : '';
  if (rule.deny?.includes(action)) return 'deny';
  if (rule.approve?.includes(action)) return 'approve';
  if (rule.approveOtherwise && !(rule.allowWithoutHardRule ?? []).includes(action)) return 'approve';
  return null;
}

/**
 * OpenClaw's tool-search ids are `<source>:<plugin>:<tool name>`
 * (`openclaw:core:web_fetch`, `mcp:github:github__list_issues`); the tool
 * runs, and reaches the hook, under its plain name.
 */
export function catalogIdToName(idOrName: string): string {
  const m = /^[A-Za-z0-9_-]+:[^:\s]*:(.+)$/.exec(idOrName);
  return m ? m[1]! : idOrName;
}

/**
 * SPEC §4: classify a call. A dispatcher wrapper (§4.1a) is classified as
 * the call that it dispatches; without a resolvable tool name it stays
 * `tool:<wrapper>` (risk execute).
 */
export function classify(catalog: HostCatalog, verbs: McpVerbs, env: GuardEnv, input: ClassifyInput): ClassifyResult {
  const params = input.params ?? {};
  const wrapperName = catalog.aliases[input.toolName] ?? input.toolName;
  const wrapper = findCatalogTool(catalog, wrapperName);
  if (wrapper?.dispatcher) {
    let rawName: string | undefined;
    for (const n of wrapper.dispatcher.nameArgs) {
      const v = params[n];
      if (typeof v === 'string' && v.trim() !== '') {
        rawName = catalogIdToName(v.trim());
        break;
      }
    }
    const innerArgsRaw = params[wrapper.dispatcher.argsArg];
    const innerArgs =
      innerArgsRaw && typeof innerArgsRaw === 'object' && !Array.isArray(innerArgsRaw) ? (innerArgsRaw as Record<string, unknown>) : {};
    const innerEntry = rawName ? findCatalogTool(catalog, catalog.aliases[rawName] ?? rawName) : undefined;
    // A dispatcher that names another dispatcher is not resolved (it asks).
    if (rawName && !innerEntry?.dispatcher) {
      const inner = classifyDirect(catalog, verbs, env, { toolName: rawName, params: innerArgs, derivedPaths: input.derivedPaths });
      inner.classification.dispatchedBy = wrapperName;
      inner.dispatched = { rawName, args: innerArgs };
      return inner;
    }
    return classifyDirect(catalog, verbs, env, { ...input, params: {} });
  }
  return classifyDirect(catalog, verbs, env, input);
}

function classifyDirect(catalog: HostCatalog, verbs: McpVerbs, env: GuardEnv, input: ClassifyInput): ClassifyResult {
  const params = input.params ?? {};
  const tool = catalog.aliases[input.toolName] ?? input.toolName;
  const entry = findCatalogTool(catalog, tool);

  let capability: string;
  let risk: Risk;
  let ingestsUntrusted = false;
  let server: string | null = null;
  let mcpTool: string | null = null;

  const mcp = entry ? null : splitMcpName(catalog, input.toolName);
  if (entry) {
    capability = entry.capability;
    risk = entry.risk;
    ingestsUntrusted = entry.ingestsUntrusted === true;
  } else if (mcp) {
    server = sanitizeName(mcp.server);
    mcpTool = mcp.tool;
    const r = mcpRisk(verbs, mcp.server, mcp.tool);
    risk = r.risk;
    ingestsUntrusted = r.ingestsUntrusted;
    capability = `mcp:${server}:${risk}:${sanitizeName(mcp.tool)}`;
  } else {
    capability = `tool:${sanitizeName(tool)}`;
    risk = 'execute';
  }

  const commands: string[] = [];
  for (const name of entry?.commandArgs ?? []) commands.push(...commandTexts(params[name]));
  const shapes = loadContract().shapes;
  if (commands.length > 0) {
    for (const name of shapes.commandTailArgs) {
      if (entry?.commandArgs?.includes(name)) continue;
      const tail = stringValues(params[name]);
      if (tail.length > 0) commands.push(`${commands[0]} ${tail.join(' ')}`, ...tail.filter((x) => /\s/.test(x.trim())));
    }
  }

  const hostCwd = env.cwd;
  let workdir = hostCwd;
  if (entry?.commandArgs?.length) {
    for (const name of WORKDIR_ARGS) {
      const v = params[name];
      if (typeof v === 'string' && v.trim() !== '') {
        workdir = resolvePath(v, hostCwd, env);
        break;
      }
    }
  }

  const paths: string[] = [];
  const forms: string[] = [];
  const treePaths: string[] = [];
  const otherTexts: string[] = [];
  let incomplete = false;
  const keep = (list: string[], items: readonly string[]): void => {
    for (const x of items) if (!list.includes(x)) list.push(x);
  };
  const add = (raw: string): string[] => {
    const text = raw.trim();
    const found = pathForms(text, env.workspace, env);
    if (OTHER_SCHEME.test(text) && !(env.platform === 'win32' && /^[a-z]:/i.test(text))) {
      // §4.4: an address is not listed as a path. A program that joins it to a directory opens a
      // relative path, so its forms count, except the address itself below the working directory.
      const climbs = /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(text);
      const itself = `/${cleanPath(text)}`;
      keep(forms, climbs ? found : found.filter((form) => !form.endsWith(itself)));
      return [];
    }
    if (found.length > 0) keep(paths, [found[0]!]);
    keep(forms, found);
    return found;
  };
  /** A path of a built-in tool. OpenClaw's file tools remove one leading `@` before they open it (§10.1). */
  const addFile = (raw: string): string[] => {
    const found = add(raw);
    if (!raw.trim().startsWith('@')) return found;
    const plain = pathForms(raw.trim().slice(1), env.workspace, env);
    keep(forms, plain);
    return [...found, ...plain];
  };
  let named = false;
  for (const name of entry?.pathArgs ?? []) {
    for (const v of pathValues(params[name], entry?.pathArgs ?? [])) {
      named = true;
      const found = addFile(v);
      if (!DESTINATIONS.has(name)) keep(treePaths, found);
    }
  }
  if (!named && entry?.pathArgs?.length) keep(treePaths, pathForms('.', env.workspace, env));
  for (const name of entry?.patchArgs ?? []) {
    for (const v of stringValues(params[name])) for (const p of patchPaths(v)) addFile(p);
  }
  for (const p of input.derivedPaths ?? []) {
    if (typeof p === 'string' && p.trim() !== '') addFile(p);
  }
  if (!entry) {
    const all = argumentStrings(params);
    incomplete = !all.complete;
    const intoFolder = new Set([...DESTINATIONS].flatMap((name) => stringValues(params[name])));
    for (const v of new Set(all.texts)) {
      if (startsLikePath(v, env.platform === 'win32')) {
        const found = add(v);
        // `/` and `//` are often a search text. A pattern such as `/**` is not.
        if (!intoFolder.has(v) && !/^[\\/]*(?:\*(?!\*).*)?$/s.test(v)) keep(treePaths, found);
      } else if (/[\\/]|^\./.test(v) && v.length <= 4096) otherTexts.push(v);
    }
  }
  // §5.4: the call works on everything below its paths.
  const isTree = risk === 'destructive' || splitWords(mcpTool ?? tool).some((w) => shapes.treeWords.includes(w));

  return {
    classification: {
      tool,
      capability,
      risk,
      ingestsUntrusted,
      persistsInstructions: entry?.persistsInstructions === true,
      egress: entry?.egress === true,
      publicResult: entry?.publicResult === true,
      paths,
      command: commands[0] ?? null,
      server,
      mcpTool,
      hardRule: toolHardRule(entry, params),
      dispatchedBy: null,
    },
    entry,
    forms,
    treePaths: isTree ? treePaths : [],
    otherTexts,
    incomplete,
    commands,
    workdir,
  };
}
