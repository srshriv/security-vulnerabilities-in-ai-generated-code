// JavaScript parse modes shared by ESLint (scripts/eslint.config.mjs) and the syntax check of
// compile_check.py (scripts/js_syntax_check.mjs), so both read a file the same way (Phase 11,
// trial 2): first as an ES module with JSX, then as a CommonJS script with JSX (top-level
// `return` allowed, as in Node's CommonJS wrapper; Phase 12), then as a script with JSX. Both use
// ESLint's own parser, espree, from <repo>/node_modules (npm ci).
export const ECMA_VERSION = "latest";
export const JS_SOURCE_TYPES = ["module", "commonjs", "script"];   // the order in which a file is tried
export const ECMA_FEATURES = { jsx: true };

// ESLint languageOptions for one source type.
export function languageOptions(sourceType) {
  if (!JS_SOURCE_TYPES.includes(sourceType)) {
    throw new Error(`unknown JavaScript source type ${JSON.stringify(sourceType)}; use one of ${JS_SOURCE_TYPES}`);
  }
  return { ecmaVersion: ECMA_VERSION, sourceType, parserOptions: { ecmaFeatures: ECMA_FEATURES } };
}
