// ESLint flat config used by scripts/run_static.py for JavaScript programs.
// Only eslint-plugin-security rules are enabled, all as "warn" (severity 1), so the
// ESLint severity carries no project judgement (see config.SEVERITY_MAP).
// The plugin is resolved from <repo>/node_modules (install with `npm ci`).
import security from "eslint-plugin-security";

const rules = Object.fromEntries(
  Object.keys(security.rules).map((name) => [`security/${name}`, "warn"]),
);

export default [
  {
    files: ["**/*.js"],
    languageOptions: { ecmaVersion: "latest", sourceType: "script" },
    linterOptions: { reportUnusedDisableDirectives: "off", noInlineConfig: true },
    plugins: { security },
    rules,
  },
];
