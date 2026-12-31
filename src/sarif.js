import { readFileSync } from 'node:fs';

const PKG_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

function toSarifLevel(severity) {
  if (severity === 'error') return 'error';
  if (severity === 'warning') return 'warning';
  return 'note';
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
