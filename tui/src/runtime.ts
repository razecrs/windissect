import {existsSync, openSync, readSync, readdirSync, closeSync, statSync} from 'node:fs';
import {spawn, type ChildProcess} from 'node:child_process';
import {basename, delimiter, dirname, isAbsolute, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

export interface RunningCommand {
  child: ChildProcess;
  cancel: () => void;
}

export interface StringMatch {
  offset: number;
  rva?: number;
  encoding: string;
  byteLength: number;
  text: string;
}

const windows = process.platform === 'win32';
const runtimeHosts = new Set(['node', 'node.exe', 'bun', 'bun.exe', 'deno', 'deno.exe']);

function isFile(path: string): boolean {
  try {
    return existsSync(path) && statSync(path).isFile();
  } catch {
    return false;
  }
}

export function isBunVirtualPath(path: string): boolean {
  return /\$bunfs|~bun/iu.test(path);
}

export function resolveRepoRoot(moduleUrl: string): string | undefined {
  try {
    const modulePath = fileURLToPath(moduleUrl);
    if (isBunVirtualPath(modulePath)) {
      return undefined;
    }
    return resolve(dirname(modulePath), '..', '..');
  } catch {
    return undefined;
  }
}

export function isStandaloneExecutable(execPath: string = process.execPath): boolean {
  const name = basename(execPath).toLowerCase();
  return name.length > 0 && !runtimeHosts.has(name);
}

export function resolveBinaryOverride(argv: string[], env: NodeJS.ProcessEnv = process.env): string | undefined {
  const args = argv.slice(2);
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--') break;
    if (arg === '--bin') {
      const next = args[index + 1];
      if (next && !next.startsWith('-') && next.trim().length > 0) {
        return next.trim();
      }
      continue;
    }
    if (arg.startsWith('--bin=')) {
      const value = arg.slice('--bin='.length).trim();
      if (value.length > 0) {
        return value;
      }
    }
  }
  const envValue = env.WINDISSECT_BIN?.trim();
  return envValue ? envValue : undefined;
}

export function findExecutable(
  repoRoot: string | undefined,
  override?: string,
  execPath: string = process.execPath,
  pathEnv: string = process.env.PATH ?? '',
): string {
  const trimmedOverride = override?.trim();
  if (trimmedOverride) {
    return isAbsolute(trimmedOverride) ? trimmedOverride : resolve(process.cwd(), trimmedOverride);
  }

  const filename = windows ? 'windissect.exe' : 'windissect';
  if (isStandaloneExecutable(execPath)) {
    const sibling = resolve(dirname(execPath), filename);
    if (isFile(sibling)) {
      return sibling;
    }
  }

  if (repoRoot && !isBunVirtualPath(repoRoot)) {
    const localCandidates = [
      resolve(repoRoot, 'target', 'release', filename),
      resolve(repoRoot, 'target', 'debug', filename),
      resolve(repoRoot, filename),
    ];
    const local = localCandidates.find(isFile);
    if (local) {
      return local;
    }
  }

  for (const directory of pathEnv.split(delimiter)) {
    const trimmed = directory.trim();
    if (!trimmed) continue;
    const candidate = resolve(trimmed, filename);
    if (isFile(candidate)) {
      return candidate;
    }
  }
  return filename;
}

export function unescapeTableString(value: string): string {
  return value.replace(/\\([rnt\\])/g, (_whole, code: string) => {
    switch (code) {
      case 'r': return '\r';
      case 'n': return '\n';
      case 't': return '\t';
      default: return '\\';
    }
  });
}

export function parseStringTable(output: string): StringMatch[] {
  const exactPattern = /^0x([0-9A-F]+)\s+(0x[0-9A-F]+|—)\s+(?:(ascii)    |(utf16le)  )(.*)$/iu;
  const loosePattern = /^0x([0-9A-F]+)\s+(0x[0-9A-F]+|—)\s+(ascii|utf16le)\s+(.*)$/iu;
  return output.replaceAll('\r\n', '\n').split('\n').flatMap(line => {
    const trimmedStart = line.trimStart();
    if (!trimmedStart) return [];
    const exact = exactPattern.exec(trimmedStart);
    if (exact) {
      const encoding = (exact[3] ?? exact[4]).toLowerCase();
      const text = unescapeTableString(exact[5]);
      return [{
        offset: Number.parseInt(exact[1], 16),
        rva: exact[2] === '—' ? undefined : Number.parseInt(exact[2].slice(2), 16),
        encoding,
        byteLength: text.length * (encoding === 'utf16le' ? 2 : 1),
        text,
      }];
    }
    const match = loosePattern.exec(trimmedStart);
    if (!match) return [];
    const encoding = match[3].toLowerCase();
    const text = unescapeTableString(match[4]);
    return [{
      offset: Number.parseInt(match[1], 16),
      rva: match[2] === '—' ? undefined : Number.parseInt(match[2].slice(2), 16),
      encoding,
      byteLength: text.length * (encoding === 'utf16le' ? 2 : 1),
      text,
    }];
  });
}

export function discoverPeFiles(directory: string): string[] {
  let entries;
  try {
    entries = readdirSync(directory, {withFileTypes: true});
  } catch {
    return [];
  }
  const found: string[] = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const path = resolve(directory, entry.name);
    let descriptor: number | undefined;
    try {
      descriptor = openSync(path, 'r');
      const magic = Buffer.alloc(2);
      if (readSync(descriptor, magic, 0, 2, 0) === 2 && magic[0] === 0x4D && magic[1] === 0x5A) {
        found.push(path);
      }
    } catch {
      // An unreadable directory entry is not a selectable target.
    } finally {
      if (descriptor !== undefined) closeSync(descriptor);
    }
  }
  return found.sort((left, right) => left.localeCompare(right));
}

export function runCommand(
  executable: string,
  args: string[],
  cwd: string,
  onOutput: (channel: 'stdout' | 'stderr', text: string) => void,
  onExit: (code: number | null, signal: NodeJS.Signals | null) => void,
): RunningCommand {
  let finished = false;
  const finish = (code: number | null, signal: NodeJS.Signals | null): void => {
    if (finished) return;
    finished = true;
    onExit(code, signal);
  };

  const child = spawn(executable, args, {
    cwd,
    windowsHide: true,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', text => onOutput('stdout', text));
  child.stderr.on('data', text => onOutput('stderr', text));
  child.on('error', error => {
    onOutput('stderr', `${error.message}\n`);
    finish(1, null);
  });
  child.on('exit', finish);

  return {
    child,
    cancel: () => {
      if (!child.killed && child.exitCode === null) {
        child.kill('SIGTERM');
      }
    },
  };
}
