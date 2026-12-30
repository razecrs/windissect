import assert from 'node:assert/strict';
import {mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {delimiter, join} from 'node:path';
import test from 'node:test';
import {
  discoverPeFiles,
  findExecutable,
  isStandaloneExecutable,
  parseStringTable,
  resolveBinaryOverride,
  resolveRepoRoot,
  runCommand,
} from '../src/runtime.js';

const exeName = process.platform === 'win32' ? 'windissect.exe' : 'windissect';
const tuiName = process.platform === 'win32' ? 'windissect-tui.exe' : 'windissect-tui';

test('resolveRepoRoot handles regular file URLs and rejects Bun virtual paths', () => {
  assert.equal(resolveRepoRoot('file:///B:/%7EBUN/root/windissect-tui.exe'), undefined);
  assert.equal(resolveRepoRoot('file:///$bunfs/root/windissect-tui'), undefined);
  assert.equal(resolveRepoRoot('not-a-valid-url'), undefined);
  const regular = resolveRepoRoot(import.meta.url);
  assert.ok(regular && regular.endsWith('windissect'));
});

test('isStandaloneExecutable distinguishes runtime hosts from compiled binaries', () => {
  assert.equal(isStandaloneExecutable('/usr/bin/node'), false);
  assert.equal(isStandaloneExecutable('C:\\Program Files\\nodejs\\node.exe'), false);
  assert.equal(isStandaloneExecutable('C:\\Users\\me\\.bun\\bin\\bun.exe'), false);
  assert.equal(isStandaloneExecutable('C:\\Tools\\windissect-tui.exe'), true);
  assert.equal(isStandaloneExecutable('/opt/windissect/windissect-tui'), true);
});

test('resolveBinaryOverride guards missing/flag values and supports --bin=', () => {
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin', 'C:\\a\\windissect.exe'], {}), 'C:\\a\\windissect.exe');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin=C:\\b\\windissect.exe'], {}), 'C:\\b\\windissect.exe');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin'], {WINDISSECT_BIN: 'env-bin'}), 'env-bin');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin', '--other'], {WINDISSECT_BIN: 'env-bin'}), 'env-bin');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin', ''], {WINDISSECT_BIN: 'env-bin'}), 'env-bin');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--bin='], {WINDISSECT_BIN: 'env-bin'}), 'env-bin');
  assert.equal(resolveBinaryOverride(['node', 'tui', '--', '--bin', 'ignored'], {}), undefined);
  assert.equal(resolveBinaryOverride(['node', 'tui'], {WINDISSECT_BIN: '  '}), undefined);
});

test('findExecutable prefers sibling windissect beside standalone TUI before PATH', () => {
  const dir = mkdtempSync(join(tmpdir(), 'windissect-tui-find-'));
  try {
    const installDir = join(dir, 'install');
    const pathDir = join(dir, 'path');
    mkdirSync(installDir);
    mkdirSync(pathDir);
    const siblingExe = join(installDir, exeName);
    const pathExe = join(pathDir, exeName);
    const fakeTui = join(installDir, tuiName);
    writeFileSync(siblingExe, 'fake');
    writeFileSync(pathExe, 'fake');
    writeFileSync(fakeTui, 'fake');

    assert.equal(findExecutable(undefined, undefined, fakeTui, pathDir), siblingExe);
    // Explicit override always wins over sibling.
    assert.equal(findExecutable(undefined, pathExe, fakeTui, pathDir), pathExe);
    // When running under Node (not standalone), repoRoot is used instead of node's directory.
    const nodeExec = process.platform === 'win32' ? join(installDir, 'node.exe') : join(installDir, 'node');
    assert.equal(findExecutable(undefined, undefined, nodeExec, `${delimiter}${pathDir}`), pathExe);
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});

test('findExecutable skips directories matching the executable name and empty PATH segments', () => {
  const dir = mkdtempSync(join(tmpdir(), 'windissect-tui-dir-'));
  try {
    const fakeRepo = join(dir, 'repo');
    const releaseDir = join(fakeRepo, 'target', 'release');
    const pathDir = join(dir, 'path');
    mkdirSync(join(releaseDir, exeName), {recursive: true}); // directory, not a file
    mkdirSync(pathDir);
    const realExe = join(pathDir, exeName);
    writeFileSync(realExe, 'fake');

    const prevCwd = process.cwd();
    const cwdExe = join(dir, exeName);
    writeFileSync(cwdExe, 'wrong-cwd-file');
    process.chdir(dir);
    try {
      assert.equal(findExecutable(fakeRepo, undefined, process.execPath, `${delimiter}${pathDir}${delimiter}`), realExe);
    } finally {
      process.chdir(prevCwd);
    }
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});

test('parseStringTable unescapes in a single pass and preserves spacing and RVAs', () => {
  const table = [
    'OFFSET       RVA          ENCODING STRING',
    '0x00001000  0x00002000   ascii    C:\\\\new\\\\test\\\\return.dll',
    '0x00001040  —            ascii     leading and trailing  ',
    '0x00001080  0x00002080   utf16le  line1\\nline2\\tend',
    '10 match(es)',
  ].join('\r\n');
  const parsed = parseStringTable(table);
  assert.equal(parsed.length, 3);
  assert.deepEqual(parsed[0], {
    offset: 0x1000,
    rva: 0x2000,
    encoding: 'ascii',
    byteLength: 'C:\\new\\test\\return.dll'.length,
    text: 'C:\\new\\test\\return.dll',
  });
  assert.deepEqual(parsed[1], {
    offset: 0x1040,
    rva: undefined,
    encoding: 'ascii',
    byteLength: ' leading and trailing  '.length,
    text: ' leading and trailing  ',
  });
  assert.deepEqual(parsed[2], {
    offset: 0x1080,
    rva: 0x2080,
    encoding: 'utf16le',
    byteLength: 'line1\nline2\tend'.length * 2,
    text: 'line1\nline2\tend',
  });
});

test('discoverPeFiles returns empty list for nonexistent directory', () => {
  assert.deepEqual(discoverPeFiles(join(tmpdir(), 'windissect-does-not-exist-987654321')), []);
});

test('runCommand reports spawn errors via onExit instead of hanging', async () => {
  const missing = join(tmpdir(), `windissect-no-such-exe-${Date.now()}${process.platform === 'win32' ? '.exe' : ''}`);
  let stderr = '';
  const result = await new Promise<{code: number | null; signal: NodeJS.Signals | null; calls: number}>(resolve => {
    let calls = 0;
    runCommand(
      missing,
      [],
      tmpdir(),
      (channel, text) => {
        if (channel === 'stderr') stderr += text;
      },
      (code, signal) => {
        calls++;
        resolve({code, signal, calls});
      },
    );
  });
  assert.equal(result.calls, 1);
  assert.equal(result.code, 1);
  assert.equal(result.signal, null);
  assert.ok(stderr.length > 0);
});
