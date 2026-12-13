#!/usr/bin/env node
/* Build the single-file Scriptable script + .scriptable import bundle.
   Uses the vendored copy of the Android app's proven core.js in
   src/core.js (Android v1.8 core, snapshotted 2026-12-14) so concurrent Android edits
   cannot change/break the iOS build. */
const fs = require('fs');
const path = require('path');

const root = __dirname;
const hash = fs.readFileSync(path.join(root, 'src/hash.js'), 'utf8');
let core = fs.readFileSync(path.join(root, 'src/core.js'), 'utf8');
const app = fs.readFileSync(path.join(root, 'src/app.js'), 'utf8');

/* In Scriptable, `module` is Scriptable's own module object; do not let
   core.js overwrite module.exports of the main script. */
core = core.replace(
  "if (typeof module !== 'undefined' && module.exports) module.exports = api;",
  '/* module.exports stripped for Scriptable build */');

const header = [
  '// Variables used by Scriptable.',
  '// These must be at the very top of the file. Do not edit.',
  '// icon-color: teal; icon-glyph: wifi;',
  ''
].join('\n');

const script = header + hash + '\n' + core + '\n' + app + '\n';

const jsPath = path.join(root, 'RouterControl.js');
fs.writeFileSync(jsPath, script);

const bundle = {
  always_run_in_app: true,
  icon: { color: 'teal', glyph: 'wifi' },
  name: 'Router Control',
  script: script,
  share_sheet_inputs: []
};
const outDir = path.join(root, '../your_files/router-control-ios');
fs.mkdirSync(outDir, { recursive: true });
const bundlePath = path.join(outDir, 'RouterControl.scriptable');
fs.writeFileSync(bundlePath, JSON.stringify(bundle));
fs.copyFileSync(jsPath, path.join(outDir, 'RouterControl.js'));

console.log('RouterControl.js bytes:', Buffer.byteLength(script));
console.log('RouterControl.scriptable bytes:', fs.statSync(bundlePath).size);
console.log('bundle parses:', !!JSON.parse(fs.readFileSync(bundlePath, 'utf8')).script);

/* Zip for easy download (the .scriptable attachment alone did not
   download for Mojahid). Best-effort: needs the `zip` CLI. */
try {
  const { execFileSync } = require('child_process');
  const zipPath = path.join(outDir, 'RouterControl-iPhone.zip');
  execFileSync('zip', ['-j', '-q', zipPath, bundlePath]);
  console.log('RouterControl-iPhone.zip bytes:', fs.statSync(zipPath).size);
} catch (e) {
  console.log('zip skipped:', e.message);
}
