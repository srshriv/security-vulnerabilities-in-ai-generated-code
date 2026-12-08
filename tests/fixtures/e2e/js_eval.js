// Fixture: evaluates a command-line argument as JavaScript (CWE-95).
const expression = process.argv[2] || "1 + 1";
console.log(eval(expression));
