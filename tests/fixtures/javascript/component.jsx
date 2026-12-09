// A .jsx file without imports or exports: JSX only.
const items = ["a", "b"];
const list = <ul>{items.map((x) => <li key={x}>{x}</li>)}</ul>;
