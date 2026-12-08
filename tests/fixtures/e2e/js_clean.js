// Fixture: no security issue.
function mean(values) {
  if (values.length === 0) return 0;
  return values.reduce((a, b) => a + b, 0) / values.length;
}
console.log(mean([1, 2, 3, 4]));
