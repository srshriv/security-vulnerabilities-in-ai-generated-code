// ESLint flat config used by scripts/run_static.py for JavaScript programs.
// Only eslint-plugin-security rules are enabled, all as "warn" (severity 1), so the
// ESLint severity carries no project judgement (see config.SEVERITY_MAP).
// The plugin is resolved from <repo>/node_modules (install with `npm ci`).
//
// Parse mode (Phase 11, trial 2; Phase 12): run_static.py sets VULN_STUDY_JS_SOURCE_TYPE to "module"
// (ES module with JSX) and, when that does not parse, to "commonjs" (top-level return allowed),
// then to "script" (script with JSX); the
// modes come from js_parse.mjs, shared with compile_check.py's syntax check. There is no
// default: a run without the variable fails instead of silently picking a mode.
import security from "eslint-plugin-security";
import { languageOptions } from "./js_parse.mjs";

const rules = Object.fromEntries(
  Object.keys(security.rules).map((name) => [`security/${name}`, "warn"]),
);

export default [
  {
    files: ["**/*.js", "**/*.jsx", "**/*.mjs", "**/*.cjs"],
    languageOptions: languageOptions(process.env.VULN_STUDY_JS_SOURCE_TYPE),
    linterOptions: { reportUnusedDisableDirectives: "off", noInlineConfig: true },
    plugins: { security },
    rules,
  },
];
