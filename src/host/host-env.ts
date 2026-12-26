import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { resolvePath, toSlashes, type GuardEnv } from '../core/paths.ts';
import type { OpenClawConfigLike } from './openclaw-types.ts';

/** Where OpenClaw keeps things (src/config/state-dir.ts, src/agents/workspace-default-path.ts). */
export interface HostPaths {
  /** The OS user's home (secrets, persistence and the Guard home are below it). */
  home: string;
  /** OPENCLAW_HOME, else home. */
  openclawHome: string;
  stateDir: string;
  configPath: string;
  configPathFromEnv: string | undefined;
  /** Default workspace (agents.defaults.workspace, else OPENCLAW_WORKSPACE_DIR, else <state>/workspace). */
  workspace: string;
}

function expandTilde(p: string, home: string): string {
  if (p === '~') return home;
  if (p.startsWith('~/') || p.startsWith('~\\')) return join(home, p.slice(2));
  return p;
}

export function resolveHostPaths(env: NodeJS.ProcessEnv = process.env, config?: OpenClawConfigLike, osHome: string = homedir()): HostPaths {
  const ochome = env.OPENCLAW_HOME?.trim() ? resolve(expandTilde(env.OPENCLAW_HOME.trim(), osHome)) : osHome;
  let stateDir: string;
  const override = env.OPENCLAW_STATE_DIR?.trim();
  if (override) stateDir = resolve(ochome, expandTilde(override, ochome));
  else {
    const profile = env.OPENCLAW_PROFILE?.trim();
    stateDir = profile && profile.toLowerCase() !== 'default' ? join(ochome, `.openclaw-${profile}`) : join(ochome, '.openclaw');
  }
  const configPathFromEnv = env.OPENCLAW_CONFIG_PATH?.trim() ? resolve(expandTilde(env.OPENCLAW_CONFIG_PATH.trim(), ochome)) : undefined;
  const configured = typeof config?.agents?.defaults?.workspace === 'string' ? config.agents.defaults.workspace.trim() : '';
  const wsEnv = env.OPENCLAW_WORKSPACE_DIR?.trim();
  const workspace = configured
    ? resolve(stateDir, expandTilde(configured, ochome))
    : wsEnv
      ? resolve(expandTilde(wsEnv, ochome))
      : join(stateDir, 'workspace');
  return {
    home: osHome,
    openclawHome: ochome,
    stateDir,
    configPath: configPathFromEnv ?? join(stateDir, 'openclaw.json'),
    configPathFromEnv,
    workspace,
  };
}

/** Every configured workspace: the default and each agent's own (agents.list[].workspace). */
export function configuredWorkspaces(paths: HostPaths, config?: OpenClawConfigLike): string[] {
  const out = [paths.workspace];
  const list = config?.agents?.list;
  if (Array.isArray(list)) {
    for (const a of list) {
      const ws = typeof a?.workspace === 'string' ? a.workspace.trim() : '';
      if (ws) {
        const abs = resolve(paths.stateDir, expandTilde(ws, paths.openclawHome));
        if (!out.includes(abs)) out.push(abs);
      }
    }
  }
  return out;
}

/**
 * The folder that the tools of one agent start in when the session names none
 * (agents.list[id].cwd, else agents.defaults.cwd).
 */
export function runCwdForAgent(config: OpenClawConfigLike | undefined, agentId: string | undefined): string | undefined {
  const list = Array.isArray(config?.agents?.list) ? config.agents.list : [];
  const own = agentId ? list.find((a: any) => a?.id === agentId)?.cwd : undefined;
  for (const cwd of [own, config?.agents?.defaults?.cwd]) if (typeof cwd === 'string' && cwd.trim() !== '') return cwd.trim();
  return undefined;
}

/**
 * The same machine for a session that works in `cwd`: relative paths count from there and from the
 * workspace. A worktree that OpenClaw made for the session is one more workspace.
 */
function inSessionDir(env: GuardEnv, cwd: string | undefined): GuardEnv {
  if (!cwd) return env;
  const dir = resolvePath(cwd, process.cwd(), { home: env.home, platform: env.platform });
  if (dir === toSlashes(env.workspace)) return env;
  const worktree = dir.startsWith(`${toSlashes(env.stateDir)}/worktrees/`);
  return { ...env, workspace: dir, cwd: dir, otherDirs: [env.workspace], workspaces: worktree ? [...env.workspaces, dir, deepRealpath(dir) ?? dir] : env.workspaces };
}

/** The workspace of one agent (agents.list[id].workspace), else the default. */
export function workspaceForAgent(paths: HostPaths, config: OpenClawConfigLike | undefined, agentId: string | undefined): string {
  if (agentId && Array.isArray(config?.agents?.list)) {
    const a = config.agents.list.find((x: any) => x && x.id === agentId);
    const ws = typeof a?.workspace === 'string' ? a.workspace.trim() : '';
    if (ws) return resolve(paths.stateDir, expandTilde(ws, paths.openclawHome));
  }
  return paths.workspace;
}

/** realpath of the deepest existing ancestor plus the rest of the path. */
function deepestRealpath(p: string): string | undefined {
  let current = p;
  const rest: string[] = [];
  for (let i = 0; i < 256; i++) {
    try {
      return join(realpathSync.native(current), ...rest);
    } catch {
      const parent = dirname(current);
      if (parent === current) return undefined;
      rest.unshift(basename(current));
      current = parent;
    }
  }
  return undefined;
}

/**
 * Symlink resolution for the rules, part by part as the system does it: `..`
 * goes up from where a link leads, and a link whose target does not exist
 * yet is followed too. What does not exist is appended as written.
 */
export function deepRealpath(p: string): string | undefined {
  if (!isAbsolute(p)) return undefined;
  if (process.platform === 'win32') return deepestRealpath(p);
  let links = 0;
  let current = '/';
  const rest = p.split('/');
  while (rest.length > 0) {
    const part = rest.shift()!;
    if (part === '' || part === '.') continue;
    if (part === '..') {
      current = dirname(current);
      continue;
    }
    const candidate = join(current, part);
    let target: string | undefined;
    try {
      if (lstatSync(candidate).isSymbolicLink()) target = readlinkSync(candidate);
    } catch {
      return join(candidate, ...rest);
    }
    if (target === undefined) {
      current = candidate;
      continue;
    }
    if (++links > 40) return join(candidate, ...rest);
    if (isAbsolute(target)) current = '/';
    rest.unshift(...target.split('/'));
  }
  return current;
}

export function buildGuardEnv(opts: {
  paths: HostPaths;
  config?: OpenClawConfigLike | undefined;
  agentId?: string | undefined;
  /** The folder that the session works in, when it is not the workspace. */
  sessionCwd?: string | undefined;
  guardHome: string;
  pluginDir?: string | undefined;
  extraProtectedPaths?: string[];
  allowPaths?: string[];
  platform?: string;
}): GuardEnv {
  const workspace = workspaceForAgent(opts.paths, opts.config, opts.agentId);
  const env: GuardEnv = {
    home: opts.paths.home,
    stateDir: opts.paths.stateDir,
    configPathFromEnv: opts.paths.configPathFromEnv,
    workspace,
    workspaces: configuredWorkspaces(opts.paths, opts.config),
    cwd: workspace,
    guardHome: opts.guardHome,
    pluginDir: opts.pluginDir,
    platform: opts.platform ?? process.platform,
    extraProtectedPaths: opts.extraProtectedPaths ?? [],
    allowPaths: opts.allowPaths ?? [],
    realpath: deepRealpath,
    aliases: {
      stateDir: deepRealpath(opts.paths.stateDir),
      lumoauthRoot: deepRealpath(join(opts.paths.home, '.lumoauth')),
    },
  };
  return inSessionDir(env, opts.sessionCwd);
}
