import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { GuardEnv } from '../../src/core/paths.ts';
import { packageRoot } from '../../src/package-root.ts';

export function loadVector<T = any>(name: string): T {
  return JSON.parse(readFileSync(join(packageRoot(), 'contract', 'vectors', name), 'utf8')) as T;
}

/** The machine that every vector assumes (contract/vectors/environment.json); `os` "windows" gives the Windows one. */
export function vectorEnv(overrides: Partial<GuardEnv> = {}, os?: string): GuardEnv {
  const all = loadVector('environment.json');
  const windows = os === 'windows';
  const e = windows ? all.windows : all;
  return {
    home: e.home,
    stateDir: e.openclaw.stateDir,
    workspace: e.openclaw.workspace,
    workspaces: [e.openclaw.workspace],
    cwd: e.openclaw.cwd,
    guardHome: e.openclaw.guardHome,
    pluginDir: e.openclaw.pluginDir,
    platform: windows ? 'win32' : 'linux',
    extraProtectedPaths: [],
    allowPaths: [],
    realpath: undefined,
    ...overrides,
  };
}
