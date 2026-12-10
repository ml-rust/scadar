// DOM helpers: data only ever reaches the page through textContent.

/** Element by id. */
export const byId = (id) => document.getElementById(id);

/** Show or hide an element with the `hidden` attribute. */
export function show(node, visible) {
  node.hidden = !visible;
}

/** Set an element's text. */
export function setText(node, text) {
  node.textContent = text;
}

/** New element with class names and text. */
export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** New button that runs `onClick`. */
export function button(label, className, onClick) {
  const node = el('button', className, label);
  node.type = 'button';
  node.addEventListener('click', onClick);
  return node;
}
