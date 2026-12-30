import {join} from 'node:path';

// Defaults and hints are paths the user accepts as typed, so they use this
// host's separator: 'ir\\symbols.json' on Linux is a file of that name in the
// current directory, not symbols.json inside ir/.
const sampleDll = process.platform === 'win32'
  ? 'C:\\Windows\\System32\\dwmapi.dll'
  : 'path/to/dwmapi.dll (copied from Windows)';
const symbolsIr = join('ir', 'symbols.json');

export type WorkflowId =
  | 'browse'
  | 'decompile'
  | 'analyze'
  | 'strings'
  | 'extract'
  | 'inventory'
  | 'verify'
  | 'classes'
  | 'emit-headers'
  | 'emit-rust'
  | 'diff'
  | 'winmd'
  | 'electron'
  | 'deps'
  | 'symbols'
  | 'manifest'
  | 'catalog'
  | 'emit-cpp'
  | 'emit-syms'
  | 'emit-evidence'
  | 'emit-asm'
  | 'emit-winrt'
  | 'prove-member-call'
  | 'doc'
  | 'record-build'
  | 'syscalls'
  | 'validate-evidence-pack'
  | 'import-oracle'
  | 'refine'
  | 'score-semantic'
  | 'scorecard'
  | 'settings'
  | 'rewindows'
  | 'update'
  | 'rollback';

export type FormValues = Record<string, string>;

/** The settings keys the Settings workflow offers. The TUI replaces them at start with the
 *  CLI's own (`windissect settings schema`), so they follow the CLI; these are the fallback. */
const settingsKeyOptions: Array<{label: string; value: string}> = [
  'symbol_servers', 'workspace', 'extraction', 'ida_path', 'update_check',
  'theme', 'font', 'font_size', 'discord_presence', 'discord_show_names',
].map(name => ({label: name, value: name}));

export function setSettingsKeys(keys: Array<{name: string; description?: string}>): Array<{label: string; value: string}> {
  const valid = keys.filter(k => typeof k?.name === 'string' && k.name.trim().length > 0);
  if (valid.length === 0) return [...settingsKeyOptions];
  const next = valid.map(k => {
    const name = k.name.trim();
    const description = typeof k.description === 'string' ? k.description.trim() : '';
    return {label: description ? `${name.padEnd(20)} ${description}` : name, value: name};
  });
  settingsKeyOptions.splice(0, settingsKeyOptions.length, ...next);
  return next;
}

export function getSettingsKeyOptions(): Array<{label: string; value: string}> {
  return [...settingsKeyOptions];
}

/** A comma-separated field as separate values. */
const list = (value: string | undefined): string[] =>
  (value ?? '').split(',').map(v => v.trim()).filter(v => v.length > 0);

export interface FieldDefinition {
  key: string;
  label: string;
  hint: string;
  initial?: string;
  optional?: boolean;
  options?: Array<{label: string; value: string}>;
}

export interface WorkflowDefinition {
  id: WorkflowId;
  label: string;
  description: string;
  accent: string;
  fields: FieldDefinition[];
}

export interface Invocation {
  args: string[];
  summary: string;
}

export const workflows: WorkflowDefinition[] = [
  {
    id: 'browse',
    label: 'Browse functions',
    description: 'Inspect recovered functions, evidence, calls and assembly.',
    accent: 'magenta',
    fields: [
      {key: 'ir', label: 'IR database', hint: join('windissect-work', 'challenge', 'ir.json')},
      {key: 'binary', label: 'Original binary', hint: 'Needed for per-function C generation', optional: true},
    ],
  },
  {
    id: 'analyze',
    label: 'Analyze everything',
    description: 'Generate IR, strings, assembly, bindings, evidence and docs.',
    accent: 'cyan',
    fields: [
      {key: 'binary', label: 'PE binary', hint: 'challenge.exe'},
      {key: 'pdb', label: 'Matching PDB', hint: 'Optional', optional: true},
      {key: 'out', label: 'Workspace', hint: join('windissect-work', 'challenge'), optional: true},
    ],
  },
  {
    id: 'decompile',
    label: 'Decompile to C',
    description: 'Generate candidate C-like pseudocode with IDA/Hex-Rays.',
    accent: 'yellow',
    fields: [
      {key: 'binary', label: 'PE binary', hint: 'challenge.exe'},
      {key: 'out', label: 'Pseudocode file', hint: 'pseudocode.c', initial: 'pseudocode.c'},
      {
        key: 'scope',
        label: 'Scope',
        hint: 'Choose which functions to emit',
        initial: 'target',
        options: [
          {label: 'Main / target code     main and reachable user logic', value: 'target'},
          {label: 'All functions          include compiler and runtime code', value: 'all'},
          {label: 'Helpers only           compiler/runtime helpers', value: 'helpers'},
        ],
      },
      {key: 'ida', label: 'IDA idat path', hint: 'Optional; auto-detected', optional: true},
    ],
  },
  {
    id: 'strings',
    label: 'Search strings',
    description: 'Find ASCII/UTF-16LE text with file offsets and PE RVAs.',
    accent: 'green',
    fields: [
      {key: 'binary', label: 'Binary', hint: 'challenge.exe'},
      {key: 'query', label: 'Contains', hint: 'Optional, e.g. flag{', optional: true},
      {key: 'min', label: 'Minimum length', hint: '4', initial: '4'},
      {key: 'encoding', label: 'Encoding', hint: 'all, ascii, or utf16', initial: 'all'},
      {key: 'limit', label: 'Result limit', hint: '200; zero is unlimited', initial: '200'},
    ],
  },
  {
    id: 'extract',
    label: 'Extract binary',
    description: 'Build IR from a PE, optionally anchored by its matching PDB.',
    accent: 'cyan',
    fields: [
      {key: 'dll', label: 'PE binary', hint: sampleDll},
      {key: 'pdb', label: 'Matching PDB', hint: 'Leave blank for PE-only recovery', optional: true},
      {key: 'out', label: 'Output IR', hint: join('ir', 'dwmapi.json'), initial: symbolsIr},
      {
        key: 'stream',
        label: 'Instruction stream storage',
        hint: 'Where decoded streams wait until the IR is written',
        initial: 'ram',
        optional: true,
        options: [
          {label: 'ram      keep in memory (default, fastest)', value: 'ram'},
          {label: 'disk     spill to a temporary file next to the output', value: 'disk'},
          {label: 'hybrid   memory up to a quarter of free RAM, then disk', value: 'hybrid'},
        ],
      },
    ],
  },
  {
    id: 'inventory',
    label: 'Exhaustive inventory',
    description: 'Collect resumable PE/PDB observations with pgressive mode.',
    accent: 'magenta',
    fields: [
      {key: 'dll', label: 'PE binary', hint: sampleDll},
      {key: 'pdb', label: 'Matching PDB', hint: 'Optional', optional: true},
      {key: 'out', label: 'Inventory root', hint: join('pgressive', 'dwmapi'), initial: 'pgressive'},
    ],
  },
  {
    id: 'verify',
    label: 'Verify IR',
    description: 'Check the invariants every IR must hold.',
    accent: 'green',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
    ],
  },
  {
    id: 'classes',
    label: 'Browse classes',
    description: 'List recovered classes ordered by member count.',
    accent: 'blue',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
    ],
  },
  {
    id: 'emit-headers',
    label: 'Generate C/C++',
    description: 'Emit verified headers with candidates kept separate.',
    accent: 'yellow',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Header directory', hint: 'headers', initial: 'headers'},
    ],
  },
  {
    id: 'emit-rust',
    label: 'Generate Rust FFI',
    description: 'Emit a buildable proof-gated Rust crate.',
    accent: 'red',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Crate directory', hint: 'rust', initial: 'rust'},
    ],
  },
  {
    id: 'diff',
    label: 'Diff two builds',
    description: 'Compare symbol, signature, implementation and call-graph changes.',
    accent: 'cyan',
    fields: [
      {key: 'old', label: 'Old IR', hint: join('ir', 'old.json')},
      {key: 'new', label: 'New IR', hint: join('ir', 'new.json')},
      {key: 'json', label: 'JSON report', hint: 'changes.json', optional: true},
      {key: 'markdown', label: 'Markdown report', hint: 'changes.md', optional: true},
    ],
  },
  {
    id: 'winmd',
    label: 'Read WinRT metadata',
    description: 'Extract WinRT types, interfaces and IIDs from a .winmd into IR.',
    accent: 'blue',
    fields: [
      {key: 'winmd', label: '.winmd file', hint: 'Windows.UI.Xaml.winmd'},
      {key: 'out', label: 'Output IR', hint: join('ir', 'winmd.json'), initial: join('ir', 'winmd.json')},
    ],
  },
  {
    id: 'electron',
    label: 'Read an Electron app',
    description: 'Archives, loader shape, Electron APIs and IPC channels.',
    accent: 'blue',
    fields: [
      {key: 'target', label: 'App folder, exe, .asar or index.js', hint: 'C:\\Program Files\\App'},
      {key: 'out', label: 'Output IR', hint: join('ir', 'electron.json'), initial: join('ir', 'electron.json')},
      {key: 'unpack', label: 'Unpack archives to', hint: 'Optional folder', optional: true},
    ],
  },
  {
    id: 'deps',
    label: 'Dependency graph',
    description: 'Which modules import which, from a set of IR files.',
    accent: 'cyan',
    fields: [
      {key: 'ir', label: 'IR files or folders', hint: 'ir (comma-separated for several)'},
      {key: 'out', label: 'Output file', hint: 'Optional', optional: true},
      {
        key: 'recursive', label: 'Subfolders', hint: 'Descend into subfolders', initial: 'no',
        options: [{label: 'No', value: 'no'}, {label: 'Yes', value: 'yes'}],
      },
    ],
  },
  {
    id: 'symbols',
    label: 'PDB locations',
    description: 'Where each binary\'s PDB lives on a symbol server.',
    accent: 'green',
    fields: [
      {key: 'files', label: 'Binaries or folders', hint: sampleDll + ' (comma-separated for several)'},
      {key: 'server', label: 'Symbol server', hint: 'Optional; default: settings symbol_servers', optional: true},
      {
        key: 'json', label: 'Format', hint: 'Table or JSON', initial: 'table',
        options: [{label: 'Table', value: 'table'}, {label: 'JSON', value: 'json'}],
      },
    ],
  },
  {
    id: 'manifest',
    label: 'Build a corpus manifest',
    description: 'A fleet target list from folders of binaries.',
    accent: 'magenta',
    fields: [
      {key: 'paths', label: 'Folders', hint: 'C:\\Windows\\System32 (comma-separated for several)'},
      {key: 'area', label: 'Area tag', hint: 'Optional', optional: true},
      {key: 'out', label: 'Manifest file', hint: 'Optional', optional: true},
      {
        key: 'recursive', label: 'Subfolders', hint: 'Descend into subfolders', initial: 'no',
        options: [{label: 'No', value: 'no'}, {label: 'Yes', value: 'yes'}],
      },
    ],
  },
  {
    id: 'catalog',
    label: 'Build history catalog',
    description: 'Summarise an archive history tree: every module, every build.',
    accent: 'magenta',
    fields: [
      {key: 'history', label: 'History folder', hint: 'history', initial: 'history'},
      {key: 'out', label: 'Output file', hint: 'Optional', optional: true},
    ],
  },
  {
    id: 'emit-cpp',
    label: 'C++ header for one class',
    description: 'Print a reconstructed C++ header for a single class.',
    accent: 'yellow',
    fields: [
      {key: 'qualified', label: 'Class', hint: 'DirectUI::Element'},
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
    ],
  },
  {
    id: 'emit-syms',
    label: 'Generate C symbol table',
    description: 'Mangled name to RVA, pinned to this build.',
    accent: 'yellow',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Output folder', hint: 'syms', initial: 'syms'},
      {key: 'name', label: 'Table name', hint: 'Optional; default: the IR file stem', optional: true},
      {key: 'base', label: 'Image base', hint: 'Optional, e.g. 0x180000000', optional: true},
    ],
  },
  {
    id: 'emit-evidence',
    label: 'Generate evidence report',
    description: 'Verified claims kept apart from evidence-only candidates.',
    accent: 'green',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Output folder', hint: 'evidence', initial: 'evidence'},
    ],
  },
  {
    id: 'emit-asm',
    label: 'Generate annotated assembly',
    description: 'Native-syntax disassembly (needs an IR with retained instructions).',
    accent: 'yellow',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Output file', hint: 'disassembly.asm', initial: 'disassembly.asm'},
    ],
  },
  {
    id: 'emit-winrt',
    label: 'Generate WinRT header',
    description: 'IIDs and vtable slots for chosen WinRT interfaces.',
    accent: 'yellow',
    fields: [
      {key: 'ir', label: 'winmd IR files', hint: join('ir', 'winmd.json') + ' (comma-separated for several)'},
      {key: 'want', label: 'Interfaces', hint: 'Windows.UI.Xaml.IUIElement (comma-separated)'},
      {key: 'out', label: 'Output folder', hint: 'winrt', initial: 'winrt'},
      {key: 'name', label: 'Header name', hint: 'winrt', initial: 'winrt'},
    ],
  },
  {
    id: 'prove-member-call',
    label: 'Prove member calls',
    description: 'Prove this-member interface calls from instruction IR into a C header.',
    accent: 'red',
    fields: [
      {key: 'ir', label: 'IR database', hint: 'IR with retained instructions'},
      {key: 'want', label: 'Wanted calls', hint: 'NAME=?Mangled@@... (comma-separated)'},
      {key: 'out', label: 'Output folder', hint: 'proofs', initial: 'proofs'},
      {key: 'name', label: 'Header name', hint: 'member', initial: 'member'},
    ],
  },
  {
    id: 'doc',
    label: 'Generate documentation',
    description: 'Markdown API reference for a module.',
    accent: 'blue',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'out', label: 'Output folder', hint: 'docs', initial: 'docs'},
    ],
  },
  {
    id: 'record-build',
    label: 'Record a build',
    description: 'Store an IR in the per-module build history and diff it with the last one.',
    accent: 'cyan',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'history', label: 'History folder', hint: 'history', initial: 'history'},
    ],
  },
  {
    id: 'syscalls',
    label: 'System call tables',
    description: 'List ntoskrnl/win32k syscall numbers; with stubs, prove them (nine checks).',
    accent: 'red',
    fields: [
      {key: 'ir', label: 'Kernel IR', hint: join('ir', 'ntoskrnl.json')},
      {
        key: 'stubs', label: 'Stub images', hint: 'ntdll.dll and/or win32u.dll (comma-separated)',
        optional: true,
      },
      {key: 'out', label: 'Write IR to', hint: 'Optional; default: over the input', optional: true},
    ],
  },
  {
    id: 'validate-evidence-pack',
    label: 'Validate evidence pack',
    description: 'Check a manual evidence corpus used to gate an automated rule.',
    accent: 'green',
    fields: [{key: 'pack', label: 'Evidence pack', hint: 'evidence-pack.json'}],
  },
  {
    id: 'import-oracle',
    label: 'Import IDA/r2 observations',
    description: 'Add normalized oracle observations to an IR\'s proof graph.',
    accent: 'magenta',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'oracle', label: 'Oracle file', hint: 'oracle.json'},
      {key: 'out', label: 'Output IR', hint: join('ir', 'with-oracle.json')},
    ],
  },
  {
    id: 'refine',
    label: 'Refine against references',
    description: 'Compare with reference headers; optionally project the semantic model.',
    accent: 'magenta',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'reference', label: 'Reference headers', hint: 'Optional folder of .h files', optional: true},
      {
        key: 'semantic', label: 'Semantic projection', hint: 'Build the proof-gated semantic model', initial: 'no',
        options: [{label: 'No', value: 'no'}, {label: 'Yes', value: 'yes'}],
      },
      {key: 'binary', label: 'Exact PE', hint: 'Required for the semantic projection', optional: true},
      {key: 'pdb', label: 'Matching PDB', hint: 'Optional', optional: true},
    ],
  },
  {
    id: 'score-semantic',
    label: 'Score semantic facts',
    description: 'Precision of verified semantic facts against an exact-build oracle.',
    accent: 'green',
    fields: [
      {key: 'ir', label: 'IR database', hint: symbolsIr, initial: symbolsIr},
      {key: 'oracle', label: 'Oracle', hint: 'oracle.json'},
      {key: 'threshold', label: 'Precision threshold', hint: '0.999', initial: '0.999'},
      {key: 'out', label: 'Report file', hint: 'Optional', optional: true},
    ],
  },
  {
    id: 'scorecard',
    label: 'Coverage scorecard',
    description: 'Coverage across IR files or workspaces, for comparing releases.',
    accent: 'green',
    fields: [
      {key: 'inputs', label: 'IR files or workspaces', hint: 'ir (comma-separated for several)'},
      {key: 'json', label: 'JSON report', hint: 'Optional', optional: true},
      {key: 'markdown', label: 'Markdown report', hint: 'Optional', optional: true},
    ],
  },
  {
    id: 'rewindows',
    label: 'ReWindows storage',
    description: 'Split an IR into small deterministic files for git, or join them back.',
    accent: 'blue',
    fields: [
      {
        key: 'action', label: 'Action', hint: 'Split or join', initial: 'split',
        options: [
          {label: 'Split an IR into files', value: 'split'},
          {label: 'Join files back into an IR', value: 'join'},
          {label: 'Join a ReWindows repo (no build/ folder)', value: 'join-without-build'},
        ],
      },
      {key: 'input', label: 'Input', hint: 'Split: the IR file; join: the split directory'},
      {key: 'out', label: 'Output', hint: 'Split: a directory; join: the IR file to write'},
    ],
  },
  {
    id: 'settings',
    label: 'Settings',
    description: 'The settings the CLI, TUI, GUI and fleet share (settings.json).',
    accent: 'white',
    fields: [
      {
        key: 'action', label: 'Action', hint: 'What to do', initial: 'show',
        options: [
          {label: 'Show all', value: 'show'},
          {label: 'Change one', value: 'set'},
          {label: 'Reset one to its default', value: 'reset'},
          {label: 'Open the file in an editor', value: 'edit'},
          {label: 'Print the file path', value: 'path'},
        ],
      },
      {key: 'key', label: 'Setting', hint: 'For change/reset', optional: true, options: settingsKeyOptions},
      {key: 'value', label: 'New value', hint: 'Lists comma-separated; empty resets', optional: true},
    ],
  },
  {
    id: 'update',
    label: 'Update Windissect',
    description: 'Install the latest release (or a chosen one), checked against its SHA-256.',
    accent: 'cyan',
    fields: [
      {
        key: 'mode', label: 'Mode', hint: 'Check or install', initial: 'check',
        options: [{label: 'Only check', value: 'check'}, {label: 'Install', value: 'install'}],
      },
      {key: 'version', label: 'Version', hint: 'Optional; default: the latest', optional: true},
    ],
  },
  {
    id: 'rollback',
    label: 'Roll back Windissect',
    description: 'Install an older release, or list the published ones.',
    accent: 'cyan',
    fields: [
      {
        key: 'mode', label: 'Mode', hint: 'List or install', initial: 'list',
        options: [{label: 'List releases', value: 'list'}, {label: 'Install', value: 'install'}],
      },
      {key: 'version', label: 'Version', hint: 'Optional; default: the release before this one', optional: true},
    ],
  },
];

const pushOption = (args: string[], flag: string, value: string | undefined): void => {
  if (value?.trim()) {
    args.push(flag, value.trim());
  }
};

export function buildInvocation(workflow: WorkflowId, values: FormValues): Invocation {
  switch (workflow) {
    case 'browse':
      return {args: ['classes', '--ir', values.ir], summary: 'Browse recovered functions'};
    case 'decompile': {
      const args = ['decompile', values.binary, '--out', values.out, '--scope', values.scope];
      pushOption(args, '--ida', values.ida);
      return {args, summary: 'Generate candidate C-like pseudocode from machine code'};
    }
    case 'analyze': {
      const args = ['analyze', values.binary];
      pushOption(args, '--pdb', values.pdb);
      pushOption(args, '--out', values.out);
      return {args, summary: 'Build a complete browsable analysis workspace'};
    }
    case 'strings': {
      const args = [
        'strings', values.binary,
        '--min-length', values.min,
        '--encoding', values.encoding,
        '--limit', values.limit,
      ];
      if (values.query?.trim()) args.splice(2, 0, values.query.trim());
      return {args, summary: 'Search binary strings and map them to PE RVAs'};
    }
    case 'extract': {
      const args = ['extract', values.dll, '--out', values.out];
      pushOption(args, '--pdb', values.pdb);
      if (values.stream?.trim() && values.stream.trim() !== 'ram') {
        args.push('--stream', values.stream.trim());
      }
      return {args, summary: 'Extract PE/PDB evidence into trustworthy IR'};
    }
    case 'inventory': {
      const args = ['pgressive', values.dll, '--out', values.out];
      pushOption(args, '--pdb', values.pdb);
      return {args, summary: 'Build an exhaustive resumable inventory'};
    }
    case 'verify': {
      return {args: ['verify', '--ir', values.ir], summary: 'Verify IR invariants'};
    }
    case 'classes':
      return {args: ['classes', '--ir', values.ir], summary: 'Browse recovered classes'};
    case 'emit-headers':
      return {
        args: ['emit-headers', '--ir', values.ir, '--out', values.out],
        summary: 'Generate proof-gated C and C++ headers',
      };
    case 'emit-rust':
      return {
        args: ['emit-rust', '--ir', values.ir, '--out', values.out],
        summary: 'Generate a proof-gated Rust FFI crate',
      };
    case 'diff': {
      const args = ['diff', values.old, values.new];
      pushOption(args, '--json-out', values.json);
      pushOption(args, '--markdown-out', values.markdown);
      return {args, summary: 'Compare two build-anchored IR databases'};
    }
    case 'winmd':
      return {args: ['winmd', values.winmd, '--out', values.out], summary: 'Extract WinRT metadata into IR'};
    case 'electron': {
      const args = ['electron', values.target, '--out', values.out];
      pushOption(args, '--unpack', values.unpack);
      return {args, summary: 'Analyse an Electron app'};
    }
    case 'deps': {
      const args = ['deps', ...list(values.ir)];
      pushOption(args, '--out', values.out);
      if (values.recursive === 'yes') args.push('--recursive');
      return {args, summary: 'Build a module dependency graph'};
    }
    case 'symbols': {
      const args = ['symbols', ...list(values.files)];
      pushOption(args, '--server', values.server);
      if (values.json === 'json') args.push('--json');
      return {args, summary: 'Report where PDBs live on the symbol server'};
    }
    case 'manifest': {
      const args = ['manifest', ...list(values.paths)];
      pushOption(args, '--area', values.area);
      pushOption(args, '--out', values.out);
      if (values.recursive === 'yes') args.push('--recursive');
      return {args, summary: 'Build a corpus manifest'};
    }
    case 'catalog': {
      const args = ['catalog', values.history];
      pushOption(args, '--out', values.out);
      return {args, summary: 'Summarise the build history'};
    }
    case 'emit-cpp':
      return {args: ['emit-cpp', values.qualified, '--ir', values.ir], summary: 'Print one class as C++'};
    case 'emit-syms': {
      const args = ['emit-syms', '--ir', values.ir, '--out', values.out];
      pushOption(args, '--name', values.name);
      pushOption(args, '--base', values.base);
      return {args, summary: 'Generate a build-pinned C symbol table'};
    }
    case 'emit-evidence':
      return {args: ['emit-evidence', '--ir', values.ir, '--out', values.out], summary: 'Write the evidence report'};
    case 'emit-asm':
      return {args: ['emit-asm', '--ir', values.ir, '--out', values.out], summary: 'Write annotated assembly'};
    case 'emit-winrt': {
      const args = ['emit-winrt'];
      for (const ir of list(values.ir)) args.push('--ir', ir);
      for (const want of list(values.want)) args.push('--want', want);
      args.push('--out', values.out, '--name', values.name);
      return {args, summary: 'Generate a WinRT interface header'};
    }
    case 'prove-member-call': {
      const args = ['prove-member-call', '--ir', values.ir];
      for (const want of list(values.want)) args.push('--want', want);
      args.push('--out', values.out, '--name', values.name);
      return {args, summary: 'Prove member interface calls'};
    }
    case 'doc':
      return {args: ['doc', '--ir', values.ir, '--out', values.out], summary: 'Generate Markdown documentation'};
    case 'record-build':
      return {
        args: ['record-build', values.ir, '--history', values.history],
        summary: 'Record the build and diff it with the previous one',
      };
    case 'syscalls': {
      const args = ['syscalls', '--ir', values.ir];
      for (const stub of list(values.stubs)) args.push('--stubs', stub);
      pushOption(args, '--out', values.out);
      return {args, summary: 'List, and with stubs prove, system call numbers'};
    }
    case 'validate-evidence-pack':
      return {args: ['validate-evidence-pack', values.pack], summary: 'Validate an evidence pack'};
    case 'import-oracle':
      return {
        args: ['import-oracle', values.ir, values.oracle, '--out', values.out],
        summary: 'Import oracle observations into the proof graph',
      };
    case 'refine': {
      const args = ['refine', '--ir', values.ir];
      pushOption(args, '--reference', values.reference);
      if (values.semantic === 'yes') args.push('--semantic');
      pushOption(args, '--binary', values.binary);
      pushOption(args, '--pdb', values.pdb);
      return {args, summary: 'Refine against references'};
    }
    case 'score-semantic': {
      const args = [
        'score-semantic', '--ir', values.ir, '--oracle', values.oracle,
        '--precision-threshold', values.threshold,
      ];
      pushOption(args, '--out', values.out);
      return {args, summary: 'Score semantic precision against an oracle'};
    }
    case 'scorecard': {
      const args = ['scorecard', ...list(values.inputs)];
      pushOption(args, '--json-out', values.json);
      pushOption(args, '--markdown-out', values.markdown);
      return {args, summary: 'Build a coverage scorecard'};
    }
    case 'rewindows': {
      const action = values.action === 'join' || values.action === 'join-without-build' ? 'join' : 'split';
      const extra = values.action === 'join-without-build' ? ['--without-build'] : [];
      return {
        args: ['rewindows', action, values.input, '--out', values.out, ...extra],
        summary: action === 'join' ? 'Join a split IR' : 'Split an IR for ReWindows',
      };
    }
    case 'settings': {
      const action = values.action || 'show';
      if (action === 'set') {
        return {args: ['settings', 'set', (values.key ?? '').trim(), values.value ?? ''], summary: 'Change a setting'};
      }
      if (action === 'reset') {
        return {args: ['settings', 'reset', (values.key ?? '').trim()], summary: 'Reset a setting to its default'};
      }
      return {args: ['settings', action], summary: 'Windissect settings'};
    }
    case 'update': {
      const args = ['update'];
      pushOption(args, '--version', values.version);
      if (values.mode !== 'install') args.push('--check');
      else args.push('--yes');
      return {args, summary: values.mode === 'install' ? 'Install a release' : 'Check for a newer release'};
    }
    case 'rollback': {
      const args = ['rollback'];
      if (values.mode !== 'install') args.push('--list');
      else {
        if (values.version?.trim()) args.push(values.version.trim());
        args.push('--yes');
      }
      return {args, summary: values.mode === 'install' ? 'Install an older release' : 'List releases'};
    }
  }
}

/** The CLI subcommands, for the parity test: every one needs a workflow (the hidden
 *  semantic-probe-helper excepted). */
export const cliCommands = [
  'decompile', 'analyze', 'strings', 'extract', 'pgressive', 'winmd', 'electron', 'deps',
  'symbols', 'manifest', 'catalog', 'emit-cpp', 'emit-headers', 'emit-rust', 'emit-syms',
  'prove-member-call', 'emit-winrt', 'emit-evidence', 'emit-asm', 'classes', 'verify', 'doc',
  'diff', 'record-build', 'validate-evidence-pack', 'syscalls', 'rewindows', 'settings', 'update',
  'rollback',
  'import-oracle', 'refine', 'score-semantic', 'scorecard',
];

export function missingRequiredFields(
  workflow: WorkflowDefinition,
  values: FormValues,
): FieldDefinition[] {
  const missing = workflow.fields.filter(field => !field.optional && !values[field.key]?.trim());
  if (workflow.id === 'settings' && ['set', 'reset'].includes(values.action) && !values.key?.trim()) {
    missing.push(workflow.fields.find(field => field.key === 'key')!);
  }
  return missing;
}

export function displayCommand(executable: string, args: string[]): string {
  const quote = (value: string): string =>
    /[\s"]/u.test(value) ? `"${value.replaceAll('"', '\\"')}"` : value;
  return [executable, ...args].map(quote).join(' ');
}
