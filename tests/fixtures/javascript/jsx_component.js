// A React component with JSX in a .js file (node --check rejects it; ESLint with JSX reads it).
import React from "react";

export default function Greeting({ name }) {
  return <div className="greeting">Hello, {name}!</div>;
}
