import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { discoverScanFiles, normalizePath, type SkipSummary } from './file-discovery.js';
import { readStagedChanges } from './staged.js';
import { withoutCodeAssignments } from './code-reference.js';
import {
  redact,
  summary,
  compilePolicy,
  createVault,
  restore,
  sealVault,
  openVault,
  isSealedVault,
  DETECTORS,
  type Mode,
  type RedactOptions,
  type Finding,
} from './index.js';
import { redactCsv } from './csv.js';
import { redactHar, type Har } from './recording.js';
import { HELP, renderHelp } from './help.js';

const VERSION: string = (() => {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: string };
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
})();
type ScanFormat = 'pretty' | 'json' | 'sarif';


interface ParsedArgs {
  opts: RedactOptions;
  files: string[];
  scanMode: boolean;
  scanFormat: ScanFormat;
  summaryMode: boolean;
  jsonMode: boolean;
  csvMode: boolean;
  harMode: boolean;
  showHelp: boolean;
  showVersion: boolean;
  listMode: boolean;
  vaultFile?: string;
  outputFile?: string;
  restoreFile?: string;
  secretEnv: string;
  vaultPasswordEnv: string;
  allowPlaintextVault: boolean;
  excludes: string[];
  maxFileSize: number;
  defaultExcludes: boolean;
  staged: boolean;
  codeFilter: boolean;
}

function csv(s: string | undefined): string[] {
  return s ? s.split(',').map((x) => x.trim()).filter(Boolean) : [];
}

function parseArgs(argv: string[]): ParsedArgs {
  const opts: RedactOptions = {};
  const files: string[] = [];
  let scanMode = false;
  let scanFormat: ScanFormat = 'pretty';
  let summaryMode = false;
  let jsonMode = false;
  let csvMode = false;
  let harMode = false;
  let showHelp = false;
  let showVersion = false;
  let listMode = false;
  let vaultFile: string | undefined;
  let outputFile: string | undefined;
  let restoreFile: string | undefined;
  let secretEnv = 'FLARE_REDACT_SECRET';
  let vaultPasswordEnv = 'FLARE_REDACT_VAULT_PASSWORD';
  let allowPlaintextVault = false;
  const excludes: string[] = [];
  let maxFileSize = 1024 * 1024;
  let defaultExcludes = true;
  let staged = false;
  let codeFilter = true;
  const terms: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    switch (a) {
      case '--scan': scanMode = true; break;
      case '--staged': scanMode = true; staged = true; break;
      case '--no-code-filter': codeFilter = false; break;
      case '--format': scanFormat = parseScanFormat(argv[++i]); break;
      case '--sarif': scanMode = true; scanFormat = 'sarif'; break;
      case '--summary': summaryMode = true; break;
      case '--json': jsonMode = true; break;
      case '--csv': csvMode = true; break;
      case '--har': harMode = true; break;
      case '--list': listMode = true; break;
      case '-h': case '--help': showHelp = true; break;
      case '-v': case '--version': showVersion = true; break;
      case '--only': opts.only = csv(argv[++i]); break;
      case '--enable': opts.enable = csv(argv[++i]); break;
      case '--preset': opts.preset = argv[++i] as RedactOptions['preset']; break;
      case '--disable': opts.disable = csv(argv[++i]); break;
      case '--allow': opts.allow = csv(argv[++i]); break;
      case '--exclude': {
        const pattern = argv[++i];
        if (!pattern) throw new Error('--exclude requires a non-empty glob');
        excludes.push(pattern);
        break;
      }
      case '--max-file-size': maxFileSize = parseByteSize(argv[++i]); break;
      case '--no-default-excludes': defaultExcludes = false; break;
      case '--mask': opts.mask = argv[++i]; break;
      case '--mode': opts.mode = parseMode(argv[++i]); break;
      case '--hash-salt': opts.hashSalt = argv[++i]; break;
      case '--min-confidence': opts.minConfidence = parseConfidence(argv[++i]); break;
      case '--refine-confidence': opts.refineConfidence = true; break;
      case '--include-values': opts.includeValues = true; break;
      case '--secret-env': secretEnv = envName(argv[++i], '--secret-env'); break;
      case '--term': { const w = argv[++i]; if (w) terms.push(w); break; }
      case '--terms': {
        const lines = readFileSync(argv[++i]!, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        terms.push(...lines);
        break;
      }
      case '--vault': vaultFile = argv[++i]; break;
      case '-o': case '--output': outputFile = argv[++i]; break;
      case '--restore': restoreFile = argv[++i]; break;
      case '--vault-password-env': vaultPasswordEnv = envName(argv[++i], '--vault-password-env'); break;
      case '--allow-plaintext-vault': allowPlaintextVault = true; break;
      default:
        if (a.startsWith('-')) {
          throw new Error(`unknown option: ${a}\nTry 'flare-redact help topics' to find what you were reaching for.`);
        }
        files.push(a);
    }
  }
  if (terms.length) opts.terms = terms;
  if (staged && files.length) throw new Error('--staged reads the git index; it takes no file arguments');
  if (staged && (summaryMode || jsonMode || csvMode || harMode || vaultFile || restoreFile)) {
    throw new Error('--staged only scans; it cannot be combined with --summary, --json, --csv, --har, --vault or --restore');
  }
  return {
    opts,
    files,
    scanMode,
    scanFormat,
    summaryMode,
    jsonMode,
    csvMode,
    harMode,
    showHelp,
    showVersion,
    listMode,
    vaultFile,
    outputFile,
    restoreFile,
    secretEnv,
    vaultPasswordEnv,
    allowPlaintextVault,
    excludes,
    maxFileSize,
    defaultExcludes,
    staged,
    codeFilter,
  };
}

function envName(value: string | undefined, flag: string): string {
  if (!value || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value)) {
    throw new Error(`${flag} requires a valid environment-variable name`);
  }
  return value;
}

function parseConfidence(value: string | undefined): number {
  const n = Number(value);
  if (value === undefined || Number.isNaN(n) || n < 0 || n > 1) {
    throw new Error(`--min-confidence requires a number between 0 and 1, got: ${value ?? '(missing)'}`);
  }
  return n;
}

function parseByteSize(value: string | undefined): number {
  const match = value?.trim().match(/^(\d+(?:\.\d+)?)\s*(b|kb|mb|gb)?$/i);
  if (!match) {
    throw new Error(`--max-file-size requires a positive byte size, got: ${value ?? '(missing)'}`);
  }
  const amount = Number(match[1]);
  const unit = (match[2] ?? 'b').toLowerCase();
  const multiplier = unit === 'gb' ? 1024 ** 3 : unit === 'mb' ? 1024 ** 2 : unit === 'kb' ? 1024 : 1;
  const bytes = Math.floor(amount * multiplier);
  if (!Number.isSafeInteger(bytes) || bytes < 1) {
    throw new Error(`--max-file-size requires a positive byte size, got: ${value}`);
  }
  return bytes;
}

function parseScanFormat(value: string | undefined): ScanFormat {
  if (value === 'pretty' || value === 'json' || value === 'sarif') return value;
  throw new Error(`invalid scan format: ${value ?? '(missing)'} (expected pretty, json, or sarif)`);
}

function parseMode(value: string | undefined): Mode {
  if (value === 'mask' || value === 'label' || value === 'hash' || value === 'pseudonym' || value === 'surrogate' || value === 'fpe') return value;
  throw new Error(`invalid mode: ${value ?? '(missing)'} (expected mask, label, hash, pseudonym, or surrogate)`);
}

function readStdin(): string {
  try {
    return readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

interface LocatedFinding extends Finding {
  file?: string;
}

type ReportFinding = Omit<LocatedFinding, 'value'>;

function reportFinding({ value: _value, ...finding }: LocatedFinding): ReportFinding {
  return finding;
}

function findingLocation(f: LocatedFinding): string {
  if (f.file && f.line !== undefined) return `${f.file}:${f.line}:${f.column ?? 1}`;
  if (f.file && f.path) return `${f.file} @ ${f.path}`;
  if (f.file) return f.file;
  if (f.path) return f.path;
  if (f.line !== undefined) return `${f.line}:${f.column ?? 1}`;
  return f.start !== undefined ? `offset ${f.start}` : '';
}

function formatFindings(findings: LocatedFinding[]): string {
  if (!findings.length) return 'No secrets found.';
  const lines = findings.map((f) => {
    const location = findingLocation(f);
    const where = location ? `\n   at ${location}` : '';
    const value = f.value !== undefined ? `\n   value: ${f.value}` : '';
    return `⚠  ${f.label} (${f.detector}) [${f.risk}, ${(f.confidence * 100).toFixed(0)}%]${where}${value}\n   ${f.why}`;
  });
  const noun = findings.length === 1 ? 'finding' : 'findings';
  return `${findings.length} ${noun}:\n\n${lines.join('\n\n')}`;
}

function formatJson(
  findings: LocatedFinding[],
  scannedFiles: string[],
  includeValues: boolean,
  skipped: SkipSummary,
): string {
  return JSON.stringify({
    schemaVersion: 2,
    tool: { name: 'flare-redact', version: VERSION },
    summary: {
      total: findings.length,
      filesScanned: scannedFiles.length,
      pathsSkipped: Object.values(skipped).reduce((total, count) => total + count, 0),
      skipped,
    },
    findings: includeValues ? findings : findings.map(reportFinding),
  }, null, 2);
}

function formatSarif(findings: LocatedFinding[]): string {
  const rules = [...new Map(findings.map((f) => [f.detector, {
    id: f.detector,
    name: f.label,
    shortDescription: { text: f.label },
    help: { text: f.why },
  }])).values()];
  const results = findings.map((f) => {
    const physicalLocation = f.file ? {
      artifactLocation: { uri: f.file },
      ...(f.line !== undefined ? { region: { startLine: f.line, startColumn: f.column ?? 1 } } : {}),
    } : undefined;
    return {
      ruleId: f.detector,
      level: f.risk === 'critical' ? 'error' : f.risk === 'high' ? 'warning' : 'note',
      message: { text: `${f.label}: ${f.why}` },
      ...(physicalLocation ? { locations: [{ physicalLocation }] } : {}),
      properties: { ...(f.path ? { path: f.path } : {}), risk: f.risk, confidence: f.confidence },
    };
  });
  return JSON.stringify({
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'flare-redact', version: VERSION, informationUri: 'https://github.com/flare-collection/flare-redact', rules } },
      results,
    }],
  }, null, 2);
}

function runScan(
  files: string[],
  jsonMode: boolean,
  opts: RedactOptions,
  format: ScanFormat,
  discovery: { excludes: string[]; maxFileSize: number; defaultExcludes: boolean },
  staged = false,
  codeFilter = true,
): number {
  const findings: LocatedFinding[] = [];
  let scannedFiles: string[] = [];
  let skipped: SkipSummary = { excluded: 0, binary: 0, oversized: 0, symlink: 0 };
  try {
    // A report is read by a person or stops a commit, so an assignment whose
    // value is code (`token = process.env.TOKEN`) is left out. Redaction never
    // uses this: it keeps masking them.
    const policy = compilePolicy(opts);
    const unassigned = compilePolicy({ ...opts, disable: [...(opts.disable ?? []), 'generic_assignment'] });
    const scanText = (text: string): Finding[] => codeFilter
      ? withoutCodeAssignments(text, policy.scan(text), () => unassigned.scan(text))
      : policy.scan(text);
    if (staged) {
      const changes = readStagedChanges(process.cwd(), discovery);
      scannedFiles = changes.files;
      skipped = { ...skipped, ...changes.skipped };
      for (const block of changes.blocks) {
        // start/end would be offsets into a fragment of the file, so they are
        // dropped; file, line and column locate the finding exactly.
        for (const { start: _start, end: _end, ...finding } of scanText(block.text)) {
          findings.push({ ...finding, file: block.file, line: block.line + (finding.line ?? 1) - 1 });
        }
      }
    } else if (files.length) {
      const result = discoverScanFiles(files, discovery);
      scannedFiles = result.files;
      skipped = result.skipped;
    }
    const inputs: Array<string | undefined> = staged ? [] : files.length ? scannedFiles : [undefined];
    for (const file of inputs) {
      const raw = file ? readFileSync(file, 'utf8') : readStdin();
      const data = jsonMode ? tryParse(raw, file) : raw;
      if (data === PARSE_ERROR) return 2;
      // Parsed JSON has no lines to read around a finding, so it is not filtered.
      const found = typeof data === 'string' ? scanText(data) : policy.scan(data);
      // Reports name files with forward slashes on every platform, as --staged
      // does with git's paths, so a report reads the same on Windows and a
      // SARIF artifact URI is a valid URI there too.
      for (const finding of found) findings.push(file ? { ...finding, file: normalizePath(file) } : finding);
    }
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n`);
    return 2;
  }

  const out = format === 'json'
    ? formatJson(findings, scannedFiles, opts.includeValues === true, skipped)
    : format === 'sarif'
      ? formatSarif(findings)
      : formatFindings(findings);
  const footer = staged && format === 'pretty' && findings.length
    ? '\n\nCommit stopped: these values are in the lines being added. Remove them, or\nskip the check once with: git commit --no-verify'
    : '';
  process.stdout.write(out + footer + '\n');
  return findings.length ? 1 : 0;
}

export async function main(argv: string[]): Promise<number> {
  // The gateway is a long-running server with its own flags; keep it out of the
  // one-shot parser rather than pretending its options belong to the same tool.
  if (argv[0] === 'gateway') {
    const { main: runGateway } = await import('./gateway/cli.js');
    return runGateway(argv.slice(1));
  }

  // `init` reads package.json and prints the integration lines to paste.
  if (argv[0] === 'init') {
    const { runInit } = await import('./init.js');
    return runInit(argv.slice(1), VERSION);
  }

  // `help` reads as a question, not a flag, so it is a subcommand: `help`,
  // `help topics`, `help <topic>` and `help <detector>` all answer something.
  if (argv[0] === 'help') {
    const { text, code } = renderHelp(argv[1]);
    (code === 0 ? process.stdout : process.stderr).write(text);
    return code;
  }

  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(argv);
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n\n${HELP}`);
    return 2;
  }
  const {
    opts,
    files,
    scanMode,
    scanFormat,
    summaryMode,
    jsonMode,
    csvMode,
    harMode,
    showHelp,
    showVersion,
    listMode,
    vaultFile,
    outputFile,
    restoreFile,
    secretEnv,
    vaultPasswordEnv,
    allowPlaintextVault,
    excludes,
    maxFileSize,
    defaultExcludes,
    staged,
    codeFilter,
  } = parsed;
  // -o writes the redacted text to a file (it may be the input file: the input
  // is read in full first). Scan reports still go to stdout.
  const write = (text: string) => {
    if (outputFile) writeFileSync(outputFile, text);
    else process.stdout.write(text);
  };

  if (!opts.transformSecret && process.env[secretEnv]) opts.transformSecret = process.env[secretEnv];
  if (opts.mode === 'fpe') {
    process.stderr.write('warning: --mode fpe is deprecated; use --mode pseudonym (this is not encryption)\n');
  }

  if (showHelp) { process.stdout.write(HELP); return 0; }
  if (showVersion) { process.stdout.write(`${VERSION}\n`); return 0; }
  if (listMode) {
    for (const d of DETECTORS) {
      process.stdout.write(`${d.default ? '●' : '○'} ${d.id.padEnd(20)} ${d.label}: ${d.why}\n`);
    }
    return 0;
  }

  if (scanMode && !summaryMode && !vaultFile && !restoreFile) {
    return runScan(files, jsonMode, opts, scanFormat, { excludes, maxFileSize, defaultExcludes }, staged, codeFilter);
  }

  let raw: string;
  try {
    raw = files.length ? files.map((f) => readFileSync(f, 'utf8')).join('\n') : readStdin();
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n`);
    return 2;
  }
  if (harMode) {
    const har = tryParse(raw);
    if (har === PARSE_ERROR) return 2;
    if (!har || typeof har !== 'object' || typeof (har as Har).log !== 'object') {
      process.stderr.write('--har expects a HAR document with a top-level "log" object\n');
      return 2;
    }
    write(JSON.stringify(redactHar(har as Har, opts), null, 2) + '\n');
    return 0;
  }

  const data: unknown = jsonMode ? tryParse(raw) : raw;
  if (jsonMode && data === PARSE_ERROR) return 2;

  const emit = (out: unknown) =>
    write(jsonMode ? JSON.stringify(out, null, 2) + '\n' : String(out));

  if (restoreFile) {
    try {
      const stored: unknown = JSON.parse(readFileSync(restoreFile, 'utf8'));
      if (isSealedVault(stored)) {
        const password = process.env[vaultPasswordEnv];
        if (!password) throw new Error(`Set ${vaultPasswordEnv} to decrypt the vault.`);
        emit(restore(data, new Map(await openVault(stored, password))));
      } else {
        if (!allowPlaintextVault) {
          throw new Error('Refusing a plaintext vault. Pass --allow-plaintext-vault only for trusted legacy files.');
        }
        emit(restore(data, stored as Record<string, string>));
      }
      return 0;
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 2;
    }
  }

  if (vaultFile) {
    try {
      const password = process.env[vaultPasswordEnv];
      if (!password) throw new Error(`Set ${vaultPasswordEnv} to encrypt the vault.`);
      const vault = createVault(opts);
      const out = vault.redact(data);
      writeFileSync(vaultFile, JSON.stringify(await sealVault(vault, password), null, 2), { mode: 0o600 });
      chmodSync(vaultFile, 0o600);
      emit(out);
      return 0;
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 2;
    }
  }

  if (summaryMode) {
    try {
      const s = summary(data, opts);
      process.stdout.write(JSON.stringify(s, null, 2) + '\n');
      return s.total ? 1 : 0;
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 2;
    }
  }

  try {
    if (jsonMode) {
      write(JSON.stringify(redact(data, opts), null, 2) + '\n');
      return 0;
    }

    if (csvMode) {
      write(redactCsv(raw, opts) + '\n');
      return 0;
    }

    write(redact(raw, opts));
    return 0;
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n`);
    return 2;
  }
}

const PARSE_ERROR = Symbol('parse-error');

function tryParse(raw: string, source?: string): unknown {
  try {
    return JSON.parse(raw);
  } catch (e) {
    process.stderr.write(`invalid JSON${source ? ` in ${source}` : ''}: ${(e as Error).message}\n`);
    return PARSE_ERROR;
  }
}
