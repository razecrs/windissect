import assert from 'node:assert/strict';
import test from 'node:test';
import {join} from 'node:path';
import {buildInvocation, displayCommand, missingRequiredFields, workflows} from '../src/commands.js';

test('extract keeps paths as separate process arguments', () => {
  const invocation = buildInvocation('extract', {
    dll: 'C:\\Program Files\\target.dll',
    pdb: 'C:\\Symbols\\target.pdb',
    out: 'work\\target.json',
  });
  assert.deepEqual(invocation.args, [
    'extract',
    'C:\\Program Files\\target.dll',
    '--out',
    'work\\target.json',
    '--pdb',
    'C:\\Symbols\\target.pdb',
  ]);
});

test('extract emits --stream only for non-default modes', () => {
  assert.deepEqual(buildInvocation('extract', {
    dll: 'big.dll', out: 'out.json', pdb: '', stream: 'ram',
  }).args, ['extract', 'big.dll', '--out', 'out.json']);
  assert.deepEqual(buildInvocation('extract', {
    dll: 'big.dll', out: 'out.json', pdb: '', stream: 'disk',
  }).args, ['extract', 'big.dll', '--out', 'out.json', '--stream', 'disk']);
  assert.deepEqual(buildInvocation('extract', {
    dll: 'big.dll', out: 'out.json', pdb: '', stream: 'hybrid',
  }).args, ['extract', 'big.dll', '--out', 'out.json', '--stream', 'hybrid']);
});

test('analyze builds a one-command workspace invocation', () => {
  assert.deepEqual(buildInvocation('analyze', {
    binary: 'challenge.exe', pdb: '', out: 'work\\challenge',
  }).args, ['analyze', 'challenge.exe', '--out', 'work\\challenge']);
});

test('decompile keeps candidate output explicit', () => {
  assert.deepEqual(buildInvocation('decompile', {
    binary: 'challenge.exe', out: 'pseudo.c', ida: '', scope: 'target',
  }).args, ['decompile', 'challenge.exe', '--out', 'pseudo.c', '--scope', 'target']);
});

test('string search emits a positional query and scan controls', () => {
  assert.deepEqual(buildInvocation('strings', {
    binary: 'challenge.exe', query: 'flag{', min: '5', encoding: 'ascii', limit: '50',
  }).args, [
    'strings', 'challenge.exe', 'flag{', '--min-length', '5', '--encoding', 'ascii', '--limit', '50',
  ]);
});

test('optional values do not emit empty flags', () => {
  assert.deepEqual(buildInvocation('verify', {ir: 'ir.json'}).args, [
    'verify', '--ir', 'ir.json',
  ]);
});

test('diff emits both requested report paths', () => {
  assert.deepEqual(buildInvocation('diff', {
    old: 'old.json', new: 'new.json', json: 'diff.json', markdown: 'diff.md',
  }).args, [
    'diff', 'old.json', 'new.json', '--json-out', 'diff.json', '--markdown-out', 'diff.md',
  ]);
});

test('required field validation uses workflow schema', () => {
  const extract = workflows.find(workflow => workflow.id === 'extract')!;
  assert.deepEqual(missingRequiredFields(extract, {dll: '', pdb: '', out: 'out.json'}).map(x => x.key), ['dll']);
});

test('default paths use the host separator', () => {
  for (const workflow of workflows) {
    for (const field of workflow.fields) {
      if (field.initial && process.platform !== 'win32') {
        assert.ok(!field.initial.includes('\\'), `${workflow.id}.${field.key} = ${field.initial}`);
      }
    }
  }
  const verify = workflows.find(workflow => workflow.id === 'verify')!;
  assert.equal(verify.fields[0].initial, join('ir', 'symbols.json'));
});

test('display command quotes only its presentation', () => {
  assert.equal(displayCommand('windissect.exe', ['extract', 'C:\\A B\\x.dll']), 'windissect.exe extract "C:\\A B\\x.dll"');
});

test('every CLI command has a workflow (1:1 with the CLI)', async () => {
  const {cliCommands} = await import('../src/commands.js');
  const ids = new Set<string>(workflows.map(w => w.id));
  // The TUI names two CLI commands differently: `pgressive` is its "inventory" workflow.
  ids.add('pgressive');
  const missing = cliCommands.filter(c => !ids.has(c));
  assert.deepEqual(missing, []);
});

test('the parity list matches the built CLI (`windissect commands --json`)', async t => {
  const {existsSync} = await import('node:fs');
  const {execFileSync} = await import('node:child_process');
  const {cliCommands} = await import('../src/commands.js');
  const exe = join('..', 'target', 'release', process.platform === 'win32' ? 'windissect.exe' : 'windissect');
  if (!existsSync(exe)) {
    t.skip('no release build of the CLI to compare against');
    return;
  }
  const schema = JSON.parse(execFileSync(exe, ['commands', '--json'], {encoding: 'utf8'})) as {commands: {name: string}[]};
  // `commands` is the front ends' own plumbing, not a workflow.
  const real = schema.commands.map(c => c.name).filter(n => n !== 'commands').sort();
  assert.deepEqual([...cliCommands].sort(), real);
});

test('rewindows splits or joins with an output path', () => {
  assert.deepEqual(buildInvocation('rewindows', {action: 'split', input: 'dxgi.json', out: 'dxgi'}).args,
    ['rewindows', 'split', 'dxgi.json', '--out', 'dxgi']);
  assert.deepEqual(buildInvocation('rewindows', {action: 'join', input: 'dxgi', out: 'back.json'}).args,
    ['rewindows', 'join', 'dxgi', '--out', 'back.json']);
  assert.deepEqual(buildInvocation('rewindows', {action: 'join-without-build', input: 'dxgi', out: 'back.json'}).args,
    ['rewindows', 'join', 'dxgi', '--out', 'back.json', '--without-build']);
});

test('settings set and reset need a key; show does not', () => {
  const settings = workflows.find(w => w.id === 'settings')!;
  assert.equal(missingRequiredFields(settings, {action: 'show', key: '', value: ''}).length, 0);
  assert.equal(missingRequiredFields(settings, {action: 'set', key: '', value: 'x'}).length, 1);
  assert.deepEqual(buildInvocation('settings', {action: 'set', key: 'theme', value: 'light'}).args,
    ['settings', 'set', 'theme', 'light']);
});

test('list fields become repeated flags or positional values', () => {
  assert.deepEqual(buildInvocation('syscalls', {ir: 'nt.json', stubs: 'ntdll.dll, win32u.dll', out: ''}).args,
    ['syscalls', '--ir', 'nt.json', '--stubs', 'ntdll.dll', '--stubs', 'win32u.dll']);
  assert.deepEqual(buildInvocation('deps', {ir: 'a.json,b.json', out: '', recursive: 'yes'}).args,
    ['deps', 'a.json', 'b.json', '--recursive']);
  assert.deepEqual(buildInvocation('update', {mode: 'check', version: ''}).args, ['update', '--check']);
  assert.deepEqual(buildInvocation('rollback', {mode: 'install', version: '1.0.1'}).args,
    ['rollback', '1.0.1', '--yes']);
});

test('setSettingsKeys validates entries and updates options cleanly', async () => {
  const {getSettingsKeyOptions, setSettingsKeys} = await import('../src/commands.js');
  const before = getSettingsKeyOptions();
  try {
    const unchanged = setSettingsKeys([{name: ''}, {name: '   '}]);
    assert.deepEqual(unchanged, before);

    const updated = setSettingsKeys([
      {name: 'theme', description: 'Colour theme'},
      {name: '  workspace  ', description: ''},
      {name: ''},
    ]);
    assert.deepEqual(updated, [
      {label: `${'theme'.padEnd(20)} Colour theme`, value: 'theme'},
      {label: 'workspace', value: 'workspace'},
    ]);
    assert.deepEqual(getSettingsKeyOptions(), updated);
    assert.deepEqual(buildInvocation('settings', {action: 'set', key: '  theme  ', value: 'light'}).args,
      ['settings', 'set', 'theme', 'light']);
    assert.deepEqual(buildInvocation('settings', {action: 'reset', key: '  workspace  '}).args,
      ['settings', 'reset', 'workspace']);
  } finally {
    setSettingsKeys(before.map(item => ({name: item.value})));
  }
});
