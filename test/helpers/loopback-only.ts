// Loaded before every test file (`node --import`, see the `test` script):
// no test may open a connection to a host that is not this machine.
//
// Every TCP and TLS connection of Node (http, https, the global fetch) starts
// in net.Socket.prototype.connect, and every name lookup in dns.lookup. A
// connection to any other host throws there, is written to standard error,
// and fails the test file with exit code 1 even when the code under test
// catches the error as a network failure.
import dns from 'node:dns';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';

const violations: string[] = [];

/** Loopback addresses and names; a socket path (IPC) has no host. */
export function isLoopbackHost(host: unknown): boolean {
  if (host === undefined || host === null || host === '') return true; // Node connects to localhost.
  if (typeof host !== 'string') return false;
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  if (/^::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/** Set while the guard's own test provokes refusals on purpose. */
let expected: string[] | undefined;

function refuse(what: string, host: unknown): never {
  const message = `test network guard: ${what} to ${JSON.stringify(host)} is not allowed; tests may only reach this machine (loopback)`;
  if (expected) {
    expected.push(message);
    throw new Error(message);
  }
  violations.push(message);
  process.exitCode = 1;
  process.stderr.write(`\n${message}\n${new Error('at').stack?.split('\n').slice(2, 9).join('\n') ?? ''}\n`);
  throw new Error(message);
}

/** The host of socket.connect(options | port | path, host?, cb?), also in Node's internal normalized form. */
function connectTarget(args: unknown[]): { host: unknown; ipc: boolean } {
  let first = args[0];
  let rest = args.slice(1);
  if (Array.isArray(first)) {
    rest = first.slice(1);
    first = first[0];
  }
  if (first !== null && typeof first === 'object') {
    const o = first as { host?: unknown; path?: unknown; port?: unknown };
    if (typeof o.path === 'string' && o.port === undefined) return { host: undefined, ipc: true };
    return { host: o.host, ipc: false };
  }
  if (typeof first === 'string' && !/^\d+$/.test(first)) return { host: undefined, ipc: true };
  return { host: typeof rest[0] === 'string' ? rest[0] : undefined, ipc: false };
}

const realConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function guardedConnect(this: net.Socket, ...args: unknown[]) {
  const target = connectTarget(args);
  if (!target.ipc && !isLoopbackHost(target.host)) refuse('a connection', target.host);
  return (realConnect as (...a: unknown[]) => net.Socket).apply(this, args);
} as typeof net.Socket.prototype.connect;

const realLookup = dns.lookup;
(dns as { lookup: unknown }).lookup = function guardedLookup(hostname: unknown, ...rest: unknown[]) {
  if (!isLoopbackHost(hostname)) refuse('a name lookup', hostname);
  return (realLookup as (...a: unknown[]) => unknown)(hostname, ...rest);
};

const realPromisesLookup = dns.promises.lookup;
(dns.promises as { lookup: unknown }).lookup = function guardedPromisesLookup(hostname: unknown, ...rest: unknown[]) {
  if (!isLoopbackHost(hostname)) refuse('a name lookup', hostname);
  return (realPromisesLookup as (...a: unknown[]) => unknown)(hostname, ...rest);
};

// `import { lookup } from 'node:dns'` in another module gets the guarded function too.
syncBuiltinESMExports();

process.on('exit', () => {
  if (violations.length === 0) return;
  process.exitCode = 1;
  process.stderr.write(`\ntest network guard: ${violations.length} connection attempt(s) to a host that is not loopback:\n  ${violations.join('\n  ')}\n`);
});

/** The attempts that the guard refused in this process and that fail the test file. */
export function refusedConnections(): readonly string[] {
  return violations;
}

/**
 * Only for the guard's own test: run code that tries to leave this machine
 * on purpose. The guard still refuses every attempt; the attempts are
 * returned and do not fail the test file.
 */
export async function withExpectedRefusals(run: () => void | Promise<void>): Promise<string[]> {
  const seen: string[] = [];
  expected = seen;
  try {
    await run();
  } finally {
    expected = undefined;
  }
  return seen;
}
