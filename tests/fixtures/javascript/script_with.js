// Valid only as a script: "with" is not allowed in strict mode, and modules are always strict.
var settings = { verbose: true };
with (settings) {
  if (verbose) console.log("verbose");
}
