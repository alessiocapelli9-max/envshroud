import type { Transform } from 'node:stream';

export type RedactionMode = 'label' | 'mask' | 'hash';

export type EnvValueType =
  | 'empty'
  | 'boolean'
  | 'port'
  | 'integer'
  | 'number'
  | 'url'
  | 'email'
  | 'json'
  | 'multiline'
  | 'string';

export interface EnvEntry {
  key: string;
  value: string;
  line: number;
  quoted: boolean;
  quoteChar: '"' | "'" | '`' | null;
  isEmpty: boolean;
  duplicate: boolean;
  unclosed: boolean;
}

export interface EnvDiagnostic {
  file: string;
  line: number;
  key?: string;
  code: string;
  message: string;
}

export interface EnvDuplicate {
  file: string;
  key: string;
  firstLine: number;
  line: number;
}

export interface ParsedEnv {
  file: string;
  values: Record<string, string>;
  entries: EnvEntry[];
  duplicates: EnvDuplicate[];
  errors: EnvDiagnostic[];
}

export interface SecretPattern {
  name: string;
  prefix: string;
  regex: RegExp;
  groupSecret?: number;
  replace?: string;
}

export interface ClassifyOptions {
  maskKeys?: Iterable<string>;
  ignoreKeys?: Iterable<string>;
}

export interface CustomPatternConfig {
  name: string;
  regex: string | RegExp;
  prefix?: string;
}

export interface RedactorOptions extends ClassifyOptions {
  mode?: RedactionMode;
  minLength?: number;
  patterns?: boolean;
  variants?: boolean;
  customPatterns?: CustomPatternConfig[];
}

export interface Redactor {
  redact(input: string): string;
  createStream(): Transform;
  readonly secretCount: number;
  readonly variantCount: number;
}

export interface EnvVariableSchema {
  key: string;
  line: number;
  type: EnvValueType;
  sensitive: boolean;
  patternMatch: string | null;
  lengthBucket: string;
  isEmpty: boolean;
  quoted: boolean;
  duplicate: boolean;
}

export interface EnvManifest {
  file: string;
  variableCount: number;
  sensitiveCount: number;
  emptyCount: number;
  variables: EnvVariableSchema[];
  errors: EnvDiagnostic[];
  duplicates: EnvDuplicate[];
}

export interface EnvIssue {
  severity: 'error' | 'warning';
  code: string;
  file: string;
  line: number | null;
  key: string | null;
  message: string;
}

export interface CheckEnvOptions extends ClassifyOptions {
  envParsed?: ParsedEnv | null;
  exampleParsed?: ParsedEnv | null;
  strict?: boolean;
  /** Report EMPTY_VALUE warnings for blank .env values. Defaults to true. */
  emptyCheck?: boolean;
}

export interface CheckEnvReport {
  ok: boolean;
  strict: boolean;
  errorCount: number;
  warningCount: number;
  issues: EnvIssue[];
}

export interface ScanFinding {
  file: string;
  line: number;
  column: number;
  ruleId: string;
  severity: 'error' | 'warning';
  preview: string;
  message: string;
}

export interface ScanOptions {
  cwd?: string;
  ignorePaths?: Iterable<string>;
  entropy?: boolean;
  entropyThreshold?: number;
  includeEnvFiles?: boolean;
  maxFileBytes?: number;
  customPatterns?: CustomPatternConfig[];
}

export interface ScanReport {
  ok: boolean;
  filesScanned: number;
  filesSkipped: number;
  errorCount: number;
  warningCount: number;
  findings: ScanFinding[];
}

export interface DiffReport {
  leftFile: string;
  rightFile: string;
  hasDrift: boolean;
  identicalCount: number;
  onlyInLeft: Array<{ key: string; type: EnvValueType; sensitive: boolean }>;
  onlyInRight: Array<{ key: string; type: EnvValueType; sensitive: boolean }>;
  changed: Array<{ key: string; leftType: EnvValueType; rightType: EnvValueType; sensitive: boolean }>;
  typeMismatch: Array<{ key: string; leftType: EnvValueType; rightType: EnvValueType; sensitive: boolean }>;
}

export interface DoctorCheck {
  id: string;
  status: 'pass' | 'warn' | 'fail' | 'info';
  message: string;
  recommendation: string | null;
}

export interface DoctorReport {
  ok: boolean;
  failCount: number;
  warnCount: number;
  checks: DoctorCheck[];
}

export interface EnvshroudConfig {
  path: string | null;
  mode?: RedactionMode;
  minLength?: number;
  patterns?: boolean;
  variants?: boolean;
  inheritMask?: boolean;
  strict?: boolean;
  entropy?: boolean;
  maskKeys: string[];
  ignoreKeys: string[];
  ignorePaths: string[];
  customPatterns: SecretPattern[];
}

export interface RunOptions extends RedactorOptions {
  envFilesValues?: Record<string, string>;
  allowKeys?: Iterable<string> | null;
  inheritMask?: boolean;
  shell?: boolean;
  cwd?: string;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
}

export interface RunResult {
  code: number;
  signal: NodeJS.Signals | null;
  secretCount: number;
}

export const SECRET_PATTERNS: SecretPattern[];

export function parseEnv(content: string, options?: { file?: string }): ParsedEnv;
export function loadEnvFile(filePath: string): ParsedEnv;
export function parseEnvJson(content: string, options?: { file?: string }): { values: Record<string, string> };
export function loadEnvJsonFile(filePath: string): { values: Record<string, string> };
export function detectSecretPattern(value: string): string | null;
export function extractUriPassword(value: string): string | null;
export function isSensitiveKey(key: string, value?: string, options?: ClassifyOptions): boolean;
export function inferValueType(value: string): EnvValueType;
export function lengthBucket(value: string): string;
export function shannonEntropy(value: string): number;
export function isHighEntropySecret(value: string, threshold?: number): boolean;
export function createRedactor(
  env?: Record<string, string | undefined>,
  options?: RedactorOptions,
): Redactor;
export function describeEnv(parsed: ParsedEnv, options?: ClassifyOptions): EnvManifest;
export function checkEnv(options?: CheckEnvOptions): CheckEnvReport;
export function scanText(
  content: string,
  options?: {
    file?: string;
    entropy?: boolean;
    entropyThreshold?: number;
    customPatterns?: CustomPatternConfig[];
  },
): ScanFinding[];
export function scanPaths(targets?: string[], options?: ScanOptions): ScanReport;
export function diffEnv(left: ParsedEnv, right: ParsedEnv, options?: ClassifyOptions): DiffReport;
export function generateExampleEnv(
  parsed: ParsedEnv,
  options?: ClassifyOptions & { placeholderAll?: boolean },
): string;
export function runDoctor(options?: { cwd?: string; configPath?: string | null }): DoctorReport;
export function scanToSarif(report: ScanReport): Record<string, unknown>;
export function checkToSarif(report: CheckEnvReport): Record<string, unknown>;
export function scanToGithubAnnotations(report: ScanReport): string;
export function checkToGithubAnnotations(report: CheckEnvReport): string;
export function loadConfig(options?: { cwd?: string; configPath?: string | null }): EnvshroudConfig;
export function compileCustomPatterns(rawList?: CustomPatternConfig[]): SecretPattern[];
export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface HookStatus {
  hasGit: boolean;
  installed: boolean;
  hookPath: string | null;
}

export const MCP_TOOLS: McpToolDefinition[];

export function callMcpTool(
  name: string,
  args?: Record<string, unknown>,
  options?: { cwd?: string; allowOutsideCwd?: boolean },
): unknown;
export function handleMcpMessage(
  message: Record<string, unknown>,
  options?: { cwd?: string; allowOutsideCwd?: boolean },
): Record<string, unknown> | null;
export function startMcpServer(options?: {
  cwd?: string;
  allowOutsideCwd?: boolean;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
}): Promise<void>;
export function getHookStatus(options?: { cwd?: string }): HookStatus;
export function installHook(options?: { cwd?: string; entropy?: boolean }): {
  installed: boolean;
  hookPath: string;
};
export function uninstallHook(options?: { cwd?: string }): {
  removed: boolean;
  hookPath: string | null;
};
export function getStagedFiles(options?: { cwd?: string }): string[];
export function getChangedFiles(baseRef: string, options?: { cwd?: string }): string[];
export function runWithRedaction(
  command: string,
  args?: string[],
  options?: RunOptions,
): Promise<RunResult>;
