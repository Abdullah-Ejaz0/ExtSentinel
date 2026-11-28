// Safe DOM building. Everything we display (extension names, finding titles,
// code snippets) comes from extensions we are auditing, which may be hostile.
// So text is only ever inserted as text: never as HTML.
//
//   el("p", { className: "muted" }, "Hello ", el("strong", {}, name))
//
// Strings become text nodes; attributes are set with setAttribute; event
// handler attributes ("on...") and HTML-injecting properties are refused.

const FORBIDDEN_PROPS = new Set(["innerHTML", "outerHTML", "srcdoc"]);

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (FORBIDDEN_PROPS.has(key) || key.toLowerCase().startsWith("on")) {
      throw new Error(`el(): refusing to set "${key}"; use addEventListener and text children`);
    }
    if (key === "className") node.className = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  append(node, ...children);
  return node;
}

export function append(parent, ...children) {
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return parent;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}
