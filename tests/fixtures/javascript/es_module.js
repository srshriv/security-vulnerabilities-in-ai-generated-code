// An ES module: import / export are only allowed in a module.
import { readFileSync } from "fs";

export function readConfig(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}
