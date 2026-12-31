import { readFileSync } from 'node:fs';

const PKG_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

function toSarifLevel(severity) {
  if (severity === 'error') return 'error';
  if (severity === 'warning') return 'warning';
  return 'note';
}

function escapeAnnotationData(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeAnnotationProp(value) {
  return escapeAnnotationData(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

/**
 * Convert `envshroud scan` findings into a SARIF 2.1.0 log compatible with
 * GitHub Code Scanning (`github/codeql-action/upload-sarif`).
 *
 * @param {ReturnType<import('./scanner.js').scanPaths>} report
 */
export function scanToSarif(report) {
  const ruleMap = new Map();
  const results = [];

  for (const finding of report.findings) {
    if (!ruleMap.has(finding.ruleId)) {
      ruleMap.set(finding.ruleId, {
        id: finding.ruleId,
        shortDescription: { text: `Detected ${finding.ruleId}` },
        defaultConfiguration: { level: toSarifLevel(finding.severity) },
      });
    }

    results.push({
      ruleId: finding.ruleId,
      level: toSarifLevel(finding.severity),
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file.replace(/\\/g, '/') },
            region: {
              startLine: finding.line,
              startColumn: finding.column,
            },
          },
        },
      ],
    });
  }

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'envshroud',
            version: PKG_VERSION,
            informationUri: 'https://github.com/alessiocapelli9-max/envshroud',
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Convert `envshroud check` report into a SARIF 2.1.0 log.
 *
 * @param {ReturnType<import('./audit.js').checkEnv>} report
 */
export function checkToSarif(report) {
  const ruleMap = new Map();
  const results = [];

  for (const issue of report.issues) {
    if (!ruleMap.has(issue.code)) {
      ruleMap.set(issue.code, {
        id: issue.code,
        shortDescription: { text: issue.code },
        defaultConfiguration: { level: toSarifLevel(issue.severity) },
      });
    }

    results.push({
      ruleId: issue.code,
      level: toSarifLevel(issue.severity),
      message: { text: issue.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: (issue.file ?? '.env').replace(/\\/g, '/') },
            region: {
              startLine: issue.line ?? 1,
            },
          },
        },
      ],
    });
  }

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'envshroud',
            version: PKG_VERSION,
            informationUri: 'https://github.com/alessiocapelli9-max/envshroud',
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Format `envshroud scan` findings as GitHub Actions workflow commands
 * (`::error file=...,line=...,col=...,title=...::message`).
 *
 * @param {ReturnType<import('./scanner.js').scanPaths>} report
 * @returns {string}
 */
export function scanToGithubAnnotations(report) {
  return (
    report.findings
      .map((f) => {
        const level = f.severity === 'error' ? 'error' : 'warning';
        const file = escapeAnnotationProp(f.file.replace(/\\/g, '/'));
        const title = escapeAnnotationProp(`envshroud [${f.ruleId}]`);
        const msg = escapeAnnotationData(f.message);
        return `::${level} file=${file},line=${f.line},col=${f.column},title=${title}::${msg}`;
      })
      .join('\n') + (report.findings.length > 0 ? '\n' : '')
  );
}

/**
 * Format `envshroud check` issues as GitHub Actions workflow commands.
 *
 * @param {ReturnType<import('./audit.js').checkEnv>} report
 * @returns {string}
 */
export function checkToGithubAnnotations(report) {
  return (
    report.issues
      .map((issue) => {
        const level = issue.severity === 'error' ? 'error' : 'warning';
        const file = escapeAnnotationProp((issue.file ?? '.env').replace(/\\/g, '/'));
        const linePart = issue.line ? `,line=${issue.line}` : '';
        const title = escapeAnnotationProp(`envshroud [${issue.code}]`);
        const msg = escapeAnnotationData(issue.message);
        return `::${level} file=${file}${linePart},title=${title}::${msg}`;
      })
      .join('\n') + (report.issues.length > 0 ? '\n' : '')
  );
}
