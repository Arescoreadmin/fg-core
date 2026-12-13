'use strict';
/**
 * Behavioural test loader (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001).
 *
 * Transpiles a dependency-free TypeScript module with the app's own
 * `typescript` dev dependency and evaluates it as CommonJS, so pure decision
 * logic is executed (not grepped) on the CI Node version without a new
 * dependency or Node type stripping.
 */
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const ts = require('typescript');

function loadTs(relativeToApp) {
  const file = path.resolve(__dirname, '..', '..', relativeToApp);
  const source = fs.readFileSync(file, 'utf8');
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      strict: true,
    },
    fileName: file,
  });
  const m = new Module(file, module);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  m._compile(outputText, file);
  return m.exports;
}

module.exports = { loadTs };
