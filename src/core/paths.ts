/**
 * The machine that the rules are evaluated against (SPEC §4.4, §5.1). Built
 * from the real environment by host/env.ts; tests inject
 * contract/vectors/environment.json.
 */
export interface GuardEnv {
  home: string;
  /** OpenClaw state dir: $OPENCLAW_STATE_DIR, else ~/.openclaw (or ~/.openclaw-<profile>). */
  stateDir: string;
  /** $OPENCLAW_CONFIG_PATH when set (also protected); the default config file is in stateDir. */
  configPathFromEnv?: string | undefined;
  /** Workspace that relative file paths resolve against. */
  workspace: string;
  /** Every configured workspace (excepted from the hostState rule). */
  workspaces: string[];
  /** Default working directory of shell tools. */
  cwd: string;
  /** Other folders that a relative path can start from: the configured workspace when the session works elsewhere. */
  otherDirs?: string[] | undefined;
  /** Guard home ($LUMOAUTH_GUARD_HOME or ~/.lumoauth/guard/openclaw). */
  guardHome: string;
  /** This plugin's install directory (protected as hostConfig). */
  pluginDir?: string | undefined;
  platform: NodeJS.Platform | string;
  extraProtectedPaths: string[];
  allowPaths: string[];
  /**
   * Resolve symlinks. Returns undefined when nothing on the path exists. It
   * gets the path as it was written, with its `..` parts: `link/../x` is not
   * `x` when `link` leads elsewhere. The default (host/host-env.ts) resolves
   * the part that exists and appends the rest.
   */
  realpath?: ((path: string) => string | undefined) | undefined;
  /**
   * Real (symlink-resolved) forms of the state dir and of `~/.lumoauth`,
   * when they differ: their rules are added for these forms too.
   */
  aliases?: { stateDir?: string | undefined; lumoauthRoot?: string | undefined } | undefined;
}

export type PathClass = 'guard' | 'hostConfig' | 'hostSkills' | 'hostState' | 'secrets' | 'secretFile' | 'persistence';

export function isCaseInsensitive(platform: string): boolean {
  return platform === 'darwin' || platform === 'win32';
}

/** Use '/' everywhere so one set of patterns works on every platform. */
export function toSlashes(p: string): string {
  return p.replace(/\\/g, '/');
}

/** The variables that Windows programs expand, below the home directory. */
const WINDOWS_VARIABLES: Record<string, string> = {
  HOME: '',
  USERPROFILE: '',
  HOMEPATH: '',
  APPDATA: '/AppData/Roaming',
  LOCALAPPDATA: '/AppData/Local',
};

/** Expand `$HOME` and `${HOME}`, and on Windows `%NAME%`, `$env:NAME` and `${env:NAME}`. */
export function expandVariables(text: string, env: Pick<GuardEnv, 'home' | 'platform'>): string {
  let out = text.replace(/\$\{HOME\}|\$HOME(?![A-Za-z0-9_])/g, () => env.home);
  if (env.platform !== 'win32') return out;
  for (const [name, below] of Object.entries(WINDOWS_VARIABLES)) {
    out = out.replace(new RegExp(`%${name}%|\\$\\{env:${name}\\}|\\$env:${name}(?![A-Za-z0-9_])`, 'gi'), () => toSlashes(env.home) + below);
  }
  return out;
}

/** An absolute or relative POSIX path without `.`, `..`, repeated or trailing slashes. */
export function cleanPath(path: string): string {
  if (path === '') return '.';
  const absolute = path.startsWith('/');
  const parts: string[] = [];
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop();
      else if (!absolute) parts.push('..');
      continue;
    }
    parts.push(part);
  }
  const joined = parts.join('/');
  if (absolute) return `/${joined}`;
  return joined || '.';
}

/** Percent-decoding as `urllib.parse.unquote` does it: UTF-8, a broken sequence stays as written. */
function unquote(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = Buffer.from(run.replace(/%/g, ''), 'hex');
    return bytes.toString('utf8');
  });
}

/** An absolute POSIX path with the links `cwd` and `root` of a process in `/proc` followed (SPEC §4.4). */
function followProc(path: string, cwd: string): string {
  if (!/(?:^|\/)proc\//.test(path)) return path;
  let out: string[] = [];
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      out.pop();
      continue;
    }
    out.push(part);
    const link = out[0] === 'proc' && (out.length === 3 || (out.length === 5 && out[2] === 'task'));
    if (link && part === 'root') out = [];
    else if (link && part === 'cwd') out = cwd.split('/').filter(Boolean);
  }
  return `/${out.join('/')}`;
}

/**
 * The paths that a `file:` address names, or null for any other text.
 *
 * `file:/a`, `file://host/a` and `file:///a` name the same file. The path is
 * percent-decoded. The first entry is the path as a URL parser reads it.
 */
function filePaths(text: string, windows: boolean): string[] | null {
  if (!/^file:/i.test(text)) return null;
  const rest = text.slice(5).replace(/^[\\/]+/, (lead) => lead.replace(/\\/g, '/'));
  const out: string[] = [];
  const add = (path: string): void => {
    const plain = unquote(path).replace(windows ? /^\/+(?=[a-z]:)/i : /(?!)/, '');
    if (plain && !out.includes(plain)) out.push(plain);
  };
  for (const part of [rest.replace(/[?#].*$/s, ''), rest]) {
    if (!part.startsWith('//')) {
      add(part);
      continue;
    }
    const below = part.slice(2);
    const slash = below.indexOf('/');
    const host = slash === -1 ? below : below.slice(0, slash);
    if (slash !== -1) add(below.slice(slash));
    if (host !== '' && host.toLowerCase() !== 'localhost') {
      add(below); // a program that only removes `file://`
      if (windows) add(part);
    }
  }
  return out;
}

/** An absolute Windows path with `/`, in one spelling: `C:/Users/ada`. `//server/share` stays a network path. */
function windowsPath(text: string, baseDir: string): string {
  const base = toSlashes(baseDir).replace(/\/+$/, '');
  let path = text.replace(/\\/g, '/');
  path = path.replace(/^\/(?:\/[?.]|\?\?)\/(UNC\/)?/i, (_all, unc: string | undefined) => (unc ? '//' : ''));
  path = path.replace(/^\/\/[^/]+\/([a-z])\$(?=\/|$)/i, '$1:'); // the share C$ of a machine is its drive C:
  path = path.replace(/^\/(?:(?:cygdrive|mnt)\/)?([a-z])(?=\/|$)/i, '$1:'); // /c/Users of Git Bash, WSL and Cygwin
  const baseDrive = /^[a-z]:/i.exec(base)?.[0] ?? '';
  const drive = /^([a-z]:)(.*)$/is.exec(path);
  if (drive !== null) {
    if (!drive[2]!.startsWith('/')) path = `${drive[1]!.toLowerCase() === baseDrive.toLowerCase() ? base : drive[1]}/${drive[2]}`;
  } else if (!path.startsWith('//')) {
    path = path.startsWith('/') ? baseDrive + path : `${base}/${path}`;
  }
  const share = path.startsWith('//');
  const parts: string[] = [];
  for (const [index, raw] of path.replace(/^\/+/, '').split('/').entries()) {
    if (index === 0 && /^[a-z]:$/i.test(raw)) {
      parts.push(raw.toUpperCase());
      continue;
    }
    const trimmed = raw.replace(/ +$/, '');
    if (trimmed === '..') {
      if (parts.length > (share ? 2 : 1)) parts.pop();
      continue;
    }
    // An alternate data stream, and the dots and spaces that Windows drops at the end of a name.
    const name = raw.replace(/:.*$/s, '').replace(/[. ]+$/, '');
    if (name) parts.push(name);
  }
  return (share ? '//' : '') + parts.join('/');
}

/** `~`, `~/x` and `~name/x`: the home directory. Every name counts as the owner's. */
const HOME_PREFIX = /^~[A-Za-z0-9._+-]*(?=[/\\]|$)/;

/**
 * Every absolute form of a path that a program could open (SPEC §4.4): the
 * lexical form first, then the other readings of `~name`, of a `file:`
 * address and of the links in `/proc`, then the real path of each. The real
 * path is taken from the path as it was written.
 */
export function pathForms(
  raw: string,
  base: string,
  env: Pick<GuardEnv, 'home' | 'platform' | 'realpath'> & Partial<Pick<GuardEnv, 'cwd' | 'otherDirs'>>,
): string[] {
  const text = raw.trim();
  if (!text) return [];
  const windows = env.platform === 'win32';
  const home = toSlashes(env.home).replace(/\/+$/, '');
  const forms: string[] = [];
  const written: string[] = [];
  const bases = [base, ...(base === env.cwd ? (env.otherDirs ?? []) : [])];
  const add = (form: string | undefined): void => {
    if (form && !forms.includes(form)) forms.push(form);
  };
  for (const reading of [...(filePaths(text, windows) ?? []), text]) {
    const expanded = expandVariables(reading, env);
    const tilde = HOME_PREFIX.exec(expanded);
    const readings = tilde ? [home + expanded.slice(tilde[0].length)] : [expanded];
    if (tilde && tilde[0] !== '~') readings.push(expanded);
    for (const path of readings) {
      for (const from of bases) {
        if (windows) {
          add(windowsPath(path, from));
          continue;
        }
        const absolute = path.startsWith('/') ? path : `${from.replace(/\/+$/, '')}/${path}`;
        add(cleanPath(followProc(absolute, from)));
        add(cleanPath(absolute));
        written.push(absolute);
      }
    }
  }
  if (env.realpath) {
    for (const path of new Set([...written, ...forms])) {
      const real = env.realpath(path);
      if (real) add(windows ? windowsPath(real, base) : toSlashes(real));
    }
  }
  return forms;
}

/** The lexical form of `p`: absolute and normalised (relative paths resolve against `base`). */
export function resolvePath(p: string, base: string, env: Pick<GuardEnv, 'home' | 'platform'>): string {
  return pathForms(p, base, { home: env.home, platform: env.platform })[0] ?? toSlashes(base);
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Compile a path pattern: `<dir>/**` matches the directory and everything
 * below it; `*` matches within one segment (so `openclaw.json*` also covers
 * `openclaw.json.bak`).
 */
export function compilePattern(pattern: string, caseInsensitive: boolean, lead = ''): RegExp {
  let p = toSlashes(pattern);
  let tail = '';
  if (p.endsWith('/**')) {
    p = p.slice(0, -3);
    tail = '(?:/.*)?';
  }
  const body = p
    .split('*')
    .map(escapeRegex)
    .join('[^/]*');
  return new RegExp(`^${lead}${body}${tail}$`, caseInsensitive ? 'is' : 's');
}

/** The literal part of a pattern before its first wildcard (for substring scans). */
export function patternRoot(pattern: string): { root: string; isDir: boolean; prefixFile: boolean } {
  const p = toSlashes(pattern);
  if (p.endsWith('/**')) {
    const dir = p.slice(0, -3);
    const star = dir.indexOf('*');
    if (star === -1) return { root: dir, isDir: true, prefixFile: false };
    // `<state>/agents/*/agent/**` → `<state>/agents/` (a directory root).
    return { root: dir.slice(0, dir.lastIndexOf('/', star)), isDir: true, prefixFile: false };
  }
  if (p.endsWith('*') && !p.slice(0, -1).includes('*')) return { root: p.slice(0, -1), isDir: false, prefixFile: true };
  const star = p.indexOf('*');
  if (star === -1) return { root: p, isDir: false, prefixFile: false };
  return { root: p.slice(0, p.lastIndexOf('/', star)), isDir: true, prefixFile: false };
}

export interface PathRules {
  caseInsensitive: boolean;
  windows: boolean;
  /** `persistence` files that count in any directory. */
  anywhere: RegExp[];
  classes: { cls: Exclude<PathClass, 'secretFile'>; patterns: string[]; regexes: RegExp[] }[];
  hostStateExceptions: RegExp[];
  /** Patterns of the classes that a shell substring scan looks for (guard, hostConfig, secrets). */
  substringPatterns: { cls: PathClass; pattern: string }[];
}

const SECRET_HOME_PATTERNS = [
  '.ssh/**',
  '.gnupg/**',
  '.aws/**',
  '.azure/**',
  '.config/gcloud/**',
  '.kube/**',
  '.docker/config.json',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.git-credentials',
  '.config/gh/hosts.yml',
  '.password-store/**',
  'Library/Keychains/**',
  '.config/google-chrome/**',
  '.config/chromium/**',
  '.mozilla/**',
  'Library/Application Support/Google/Chrome/**',
  'Library/Application Support/Firefox/**',
];

const PERSISTENCE_HOME_PATTERNS = [
  '.bashrc',
  '.bash_profile',
  '.profile',
  '.zshrc',
  '.zprofile',
  '.zshenv',
  '.config/fish/config.fish',
  '.config/autostart/**',
  '.config/systemd/user/**',
  'Library/LaunchAgents/**',
  '.claude.json',
];

/** SPEC §5.1: the same two classes on Windows. */
const WINDOWS_SECRETS = [
  'AppData/Roaming/gcloud/**',
  'AppData/Roaming/GitHub CLI/hosts.yml',
  'AppData/Roaming/gnupg/**',
  'AppData/Roaming/Microsoft/Credentials/**',
  'AppData/Local/Microsoft/Credentials/**',
  'AppData/Roaming/Microsoft/Protect/**',
  'AppData/Local/Google/Chrome/User Data/**',
  'AppData/Local/Microsoft/Edge/User Data/**',
  'AppData/Roaming/Mozilla/Firefox/**',
];
const WINDOWS_PERSISTENCE = [
  'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**',
  'Documents/PowerShell/*.ps1',
  'Documents/WindowsPowerShell/*.ps1',
];

/** SPEC §5.1 `persistence`: files in any directory from which a coding agent, an editor or Git runs code later. */
const PERSISTENCE_ANYWHERE = [
  '.claude/settings*.json',
  '.claude/hooks/**',
  '.claude/agents/**',
  '.claude/commands/**',
  '.claude/skills/**',
  '.claude/plugins/**',
  '.mcp.json',
  '.cursor/mcp.json',
  '.cursor/hooks.json',
  '.codex/config.toml',
  '.codex/hooks.json',
  '.gemini/settings.json',
  '.vscode/tasks.json',
  '.vscode/mcp.json',
  '.git/hooks/**',
];

/** SPEC §5.1 `secretFile`: the environment and the open files of a process. */
const PROCESS_SECRET = /^\/proc\/[^/]+\/(?:task\/[^/]+\/)?(?:environ|fd\/.+)$/s;

/** Whether a path is the environment or an open file of a process. */
export function isProcessSecret(path: string): boolean {
  return PROCESS_SECRET.test(path);
}

function asDirPattern(p: string): string {
  return p.endsWith('/**') ? p : `${p}/**`;
}

/** Build the §5.1 path rules for OpenClaw from the environment. */
export function buildPathRules(env: GuardEnv): PathRules {
  const ci = isCaseInsensitive(String(env.platform));
  const home = toSlashes(env.home).replace(/\/+$/, '');
  const state = toSlashes(env.stateDir).replace(/\/+$/, '');
  const abs = (p: string) => resolvePath(p, home, env);

  const states = [state];
  const realState = env.aliases?.stateDir ? toSlashes(env.aliases.stateDir).replace(/\/+$/, '') : '';
  if (realState && realState !== state) states.push(realState);

  const guard = [`${home}/.lumoauth/**`];
  const realLumo = env.aliases?.lumoauthRoot ? toSlashes(env.aliases.lumoauthRoot).replace(/\/+$/, '') : '';
  if (realLumo && realLumo !== `${home}/.lumoauth`) guard.push(`${realLumo}/**`);
  const guardHome = abs(env.guardHome);
  if (!guardHome.startsWith(`${home}/.lumoauth/`) && guardHome !== `${home}/.lumoauth`) guard.push(`${guardHome}/**`);

  const hostConfig = states.flatMap((s) => [
    `${s}/openclaw.json*`,
    `${s}/.env`,
    `${s}/credentials/**`,
    `${s}/agents/*/agent/**`,
    `${s}/npm/**`,
    `${s}/extensions/**`,
    `${s}/state/**`,
  ]);
  if (env.configPathFromEnv) hostConfig.push(`${abs(env.configPathFromEnv)}*`);
  if (env.pluginDir) hostConfig.push(`${abs(env.pluginDir)}/**`);

  // Skills: the model reads them (instructions); only the owner writes them.
  const hostSkills = states.flatMap((s) => [`${s}/skills/**`, `${s}/plugin-skills/**`]);

  const hostState = states.map((s) => `${s}/**`);
  const exceptions = [
    ...states.map((s) => `${s}/workspace*/**`),
    ...env.workspaces.map((w) => asDirPattern(abs(w))),
    ...env.allowPaths.filter((p) => p.trim() !== '').map((p) => asDirPattern(abs(p))),
  ];

  const windows = env.platform === 'win32';
  const secrets = [
    ...[...SECRET_HOME_PATTERNS, ...(windows ? WINDOWS_SECRETS : [])].map((p) => `${home}/${p}`),
    ...env.extraProtectedPaths.filter((p) => p.trim() !== '').map((p) => asDirPattern(abs(p))),
  ];
  const persistence = [...PERSISTENCE_HOME_PATTERNS, ...(windows ? WINDOWS_PERSISTENCE : [])].map((p) => `${home}/${p}`);

  const mk = (cls: Exclude<PathClass, 'secretFile'>, patterns: string[]) => ({
    cls,
    patterns,
    regexes: patterns.map((p) => compilePattern(p, ci)),
  });
  return {
    caseInsensitive: ci,
    windows,
    anywhere: PERSISTENCE_ANYWHERE.map((p) => compilePattern(p, ci, '(?:.*/)?')),
    classes: [
      mk('guard', guard),
      mk('hostConfig', hostConfig),
      mk('hostSkills', hostSkills),
      mk('hostState', hostState),
      mk('secrets', secrets),
      mk('persistence', persistence),
    ],
    hostStateExceptions: exceptions.map((p) => compilePattern(p, ci)),
    substringPatterns: [
      ...guard.map((pattern) => ({ cls: 'guard' as const, pattern })),
      ...hostConfig.map((pattern) => ({ cls: 'hostConfig' as const, pattern })),
      ...secrets.map((pattern) => ({ cls: 'secrets' as const, pattern })),
    ],
  };
}

const SECRET_FILE_ALLOWED_ENV = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);

/** SPEC §5.1 `secretFile`: `.env`, `.env.*` (not the example files), `*.pem`, `*.key`, SSH private key names. */
export function isSecretFileName(name: string, caseInsensitive: boolean): boolean {
  const n = caseInsensitive ? name.toLowerCase() : name;
  if (n === '.env') return true;
  if (n.startsWith('.env.')) return !SECRET_FILE_ALLOWED_ENV.has(n);
  if (n.endsWith('.pem') || n.endsWith('.key')) return n.length > 4;
  return n.startsWith('id_rsa') || n.startsWith('id_ed25519') || n.startsWith('id_ecdsa');
}

function baseName(p: string): string {
  const s = toSlashes(p).replace(/\/+$/, '');
  return s.slice(s.lastIndexOf('/') + 1);
}

/** Windows short names (`SSH~1`) of protected folders and files, written in full. */
function longNames(rules: PathRules, path: string): string {
  if (!rules.windows || !path.includes('~')) return path;
  const parts = path.split('/');
  for (const [index, part] of parts.entries()) {
    const short = /^([^~]{1,6})~\d+(?:\.[^.]{0,3})?$/.exec(part);
    if (!short) continue;
    const stem = short[1]!.toLowerCase();
    for (const pattern of rules.classes.flatMap((c) => c.patterns)) {
      const root = pattern.split('/');
      if (root.length <= index || parts.slice(0, index).some((name, i) => name.toLowerCase() !== root[i]!.toLowerCase())) continue;
      if (root[index]!.toLowerCase().replace(/[. ]/g, '').startsWith(stem)) {
        parts[index] = root[index]!.replace(/\*/g, '');
        break;
      }
    }
    if (parts[index] === part && stem === 'env') parts[index] = '.env';
  }
  return parts.join('/');
}

/** The first §5.1 class that matches an absolute path, in the table's order. */
export function classifyPath(rules: PathRules, absPath: string): PathClass | null {
  const p = longNames(rules, toSlashes(absPath));
  for (const c of rules.classes) {
    if (c.cls === 'persistence') {
      // secretFile comes before persistence in the table.
      if (isSecretFileName(baseName(p), rules.caseInsensitive) || isProcessSecret(p)) return 'secretFile';
      if (rules.anywhere.some((r) => r.test(p))) return c.cls;
    }
    if (!c.regexes.some((r) => r.test(p))) continue;
    if (c.cls === 'hostState' && rules.hostStateExceptions.some((r) => r.test(p))) continue;
    return c.cls;
  }
  return null;
}

/**
 * The protected class that a path with a wildcard can match (guard,
 * hostConfig, secrets), or that is below the path (guard, secrets), as SPEC
 * §5.4 states. `below`: the call works on everything below its path.
 */
export function reachesProtected(rules: PathRules, absPath: string, below: boolean): PathClass | null {
  const parts = longNames(rules, toSlashes(absPath)).replace(/\/+$/, '').split('/');
  const flags = rules.caseInsensitive ? 'is' : 's';
  const fold = (text: string): string => (rules.caseInsensitive ? text.toLowerCase() : text);
  for (const c of rules.classes) {
    if (c.cls !== 'guard' && c.cls !== 'hostConfig' && c.cls !== 'secrets') continue;
    for (const pattern of c.patterns) {
      const root = pattern.replace(/\/\*\*$/, '').split('/');
      let wild = false;
      let same = true;
      for (let i = 0; same && i < Math.min(parts.length, root.length); i++) {
        const part = parts[i]!;
        // `openclaw.json*` stands for the file itself here.
        const name = root[i]!.replace(/(?<=.)\*$/, '');
        if (part === '**') {
          wild = true;
          break;
        }
        if (!/[*?[{]/.test(part)) {
          same = fold(part) === fold(name) || root[i] === '*';
          continue;
        }
        wild = true;
        if (/[[{]/.test(part) || root[i] === '*') continue; // a set of characters or words: it is taken to match
        same = new RegExp(`^${Array.from(part, (ch) => (ch === '*' ? '.*' : ch === '?' ? '.' : escapeRegex(ch))).join('')}$`, flags).test(name);
      }
      if (!same) continue;
      if (parts.length >= root.length || parts.includes('**')) {
        if (wild) return c.cls;
      } else if (below && c.cls !== 'hostConfig') return c.cls;
    }
  }
  return null;
}
