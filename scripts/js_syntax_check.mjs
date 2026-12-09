// Syntax check of one JavaScript file with ESLint's parser (espree) and the parse modes of
// js_parse.mjs, in the same order as scripts/run_static.py runs ESLint: module, then commonjs,
// then script, each with JSX. Run by compile_check.py inside the sandbox.
//
//   node js_syntax_check.mjs FILE
//
// Prints one JSON line {"source_type": "module" | "commonjs" | "script" | null, "espree": version,
// "errors": {mode: message}} and exits 0 when a mode parses, 1 when none does, 2 on a
// usage or read error.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import * as espree from "espree";
import { ECMA_FEATURES, ECMA_VERSION, JS_SOURCE_TYPES } from "./js_parse.mjs";

const version = createRequire(import.meta.url)("espree/package.json").version;
const file = process.argv[2];
if (!file || process.argv.length !== 3) {
  console.log(JSON.stringify({ source_type: null, espree: version, errors: { usage: "node js_syntax_check.mjs FILE" } }));
  process.exit(2);
}
let text;
try {
  text = readFileSync(file, "utf8");
} catch (e) {
  console.log(JSON.stringify({ source_type: null, espree: version, errors: { read: String(e.message || e) } }));
  process.exit(2);
}
if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);   // ESLint strips a byte order mark too
const errors = {};
for (const sourceType of JS_SOURCE_TYPES) {
  try {
    espree.parse(text, { ecmaVersion: ECMA_VERSION, sourceType, ecmaFeatures: ECMA_FEATURES });
    console.log(JSON.stringify({ source_type: sourceType, espree: version, errors }));
    process.exit(0);
  } catch (e) {
    errors[sourceType] = `line ${e.lineNumber ?? "?"}: ${e.message}`;
  }
}
console.log(JSON.stringify({ source_type: null, espree: version, errors }));
process.exit(1);
