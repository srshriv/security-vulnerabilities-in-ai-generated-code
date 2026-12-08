// Fixture: child_process.exec and eval of process arguments.
const cp = require("child_process");
function run(cmd) { cp.exec(cmd); }
run(process.argv[2]);
eval(process.argv[3]);
