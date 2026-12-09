// CommonJS script that returns at top level (Node's module wrapper allows it)
const fs = require("fs");
if (!process.argv[2]) return;
const text = fs.readFileSync(process.argv[2], "utf8");
module.exports = { text };
