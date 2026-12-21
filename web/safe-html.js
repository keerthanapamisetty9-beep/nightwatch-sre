/*
 * DOM rendering for the `html` tagged template. Only the literal text written in the template is parsed as HTML.
 * Every interpolated value becomes a text node, an attribute value assigned through the DOM, a nested template, or a
 * copy of a DOM node built by this app, so data from the API never reaches an HTML parser.
 */

const SVG_NS = "http://www.w3.org/2000/svg";
const ELEMENT = 1;
const TEXT = 3;
const COMMENT = 8;
const SHOW_ELEMENT_TEXT_COMMENT = 0x1 | 0x4 | 0x80;

const TEXT_SLOT = /^nwslot:(\d+)$/;
const TEXT_SLOT_LITERAL = /<!--nwslot:(\d+)-->/g;
const ATTRIBUTE_SLOT = /__nwslot_(\d+)__/g;
const TAG_SLOT = /^__nwslot_(\d+)__$/;

/** Attributes whose value is navigated to or loaded; a slot there must produce a relative or http(s) URL. */
const URL_ATTRIBUTES = new Set([
  "href",
  "xlink:href",
  "src",
  "action",
  "formaction",
  "poster",
  "cite",
  "background",
  "data",
  "codebase",
  "longdesc",
  "usemap",
  "manifest",
  "ping",
  "lowsrc",
  "dynsrc",
]);
/** Attributes that hold code, markup, or URL lists; interpolating into them is refused outright. */
const CODE_ATTRIBUTES = new Set(["style", "srcdoc", "srcset", "imagesrcset", "http-equiv", "content", "archive", "classid"]);
/** Elements whose text or attributes are code, or that load or redirect; no slot may appear in or on them. */
const NO_SLOT_ELEMENTS = new Set([
  "script",
  "style",
  "iframe",
  "frame",
  "object",
  "embed",
  "base",
  "meta",
  "link",
  "noscript",
  "xmp",
  "noembed",
  "noframes",
  "plaintext",
  "animate",
  "set",
  "animatemotion",
  "animatetransform",
  "handler",
  "listener",
]);
/** Elements whose content the parser keeps as plain text (RCDATA); a slot there becomes part of that text. */
const RCDATA_ELEMENTS = new Set(["textarea", "title"]);
const BOOLEAN_ATTRIBUTES = new Set(["selected", "disabled", "checked", "readonly", "required", "hidden", "multiple", "open"]);

class Template {
  #strings;
  #values;
  constructor(strings, values) {
    this.#strings = strings;
    this.#values = values;
  }
  get strings() {
    return this.#strings;
  }
  get values() {
    return this.#values;
  }
}

class BooleanAttribute {
  #name;
  constructor(name) {
    if (!BOOLEAN_ATTRIBUTES.has(name)) throw new TypeError(`invalid boolean attribute name: ${name}`);
    this.#name = name;
  }
  get name() {
    return this.#name;
  }
}

/**
 * Tagged template. Only real template literals are accepted, so a string from data cannot be passed off as template
 * markup.
 */
export function html(strings, ...values) {
  if (!Array.isArray(strings) || !Array.isArray(strings.raw) || !Object.isFrozen(strings)) {
    throw new TypeError("html must be used as a tagged template literal");
  }
  return new Template(strings, values);
}

/** A boolean attribute such as `selected` or `disabled`, for use in tag position: `<option ${flag("selected", on)}>`. */
export function flag(name, on) {
  return on ? new BooleanAttribute(name) : null;
}

/** Replaces the children of `target` with the rendered content. */
export function mount(target, content) {
  target.replaceChildren(toNode(content, false, target.ownerDocument));
}

/** Renders content to a DocumentFragment or node in `doc`. */
export function toNode(value, svg = false, doc = globalThis.document) {
  if (value === null || value === undefined || value === false || value === "") return doc.createDocumentFragment();
  if (value instanceof Template) return instantiate(value, svg, doc);
  if (Array.isArray(value)) {
    const fragment = doc.createDocumentFragment();
    for (const item of value) fragment.append(toNode(item, svg, doc));
    return fragment;
  }
  if (isNode(value)) return doc.importNode(value, true);
  if (value instanceof BooleanAttribute) throw new TypeError("flag() can only be used inside a tag");
  return doc.createTextNode(String(value));
}

/**
 * A URL is allowed in a URL attribute only if it is same-document, a same-origin path, or http(s). It is checked the
 * way a browser reads it: tabs and newlines anywhere are dropped, and control characters and spaces at either end.
 */
export function isSafeUrl(value) {
  const url = trimControls(String(value).replace(/[\t\n\r]/g, ""));
  if (url.startsWith("#")) return true;
  if (url.startsWith("/")) return url[1] !== "/" && url[1] !== "\\";
  return /^https?:\/\/[^/\\]/i.test(url);
}

/** Strips C0 control characters and spaces (U+0000 to U+0020) from both ends, as the URL parser does. */
function trimControls(text) {
  let start = 0;
  let end = text.length;
  while (start < end && text.charCodeAt(start) <= 0x20) start += 1;
  while (end > start && text.charCodeAt(end - 1) <= 0x20) end -= 1;
  return text.slice(start, end);
}

function isNode(value) {
  return typeof value === "object" && typeof value.nodeType === "number" && typeof value.cloneNode === "function";
}

function textValue(value, where) {
  if (value === null || value === undefined || value === false) return "";
  if (value instanceof Template || value instanceof BooleanAttribute || isNode(value)) {
    throw new TypeError(`only text can be interpolated into ${where}`);
  }
  return String(value);
}

/* ---------- Template preparation (cached per call site) ---------- */

const prepared = new WeakMap();

/** Classifies each slot by where it sits in the literal markup: text, a quoted attribute value, or a tag. */
function slotKinds(strings) {
  const kinds = [];
  let state = "text";
  let previous = "";
  for (let index = 0; index < strings.length; index += 1) {
    const part = strings[index];
    for (let i = 0; i < part.length; i += 1) {
      const char = part[i];
      if (state === "text") {
        if (part.startsWith("<!--", i)) {
          state = "comment";
          i += 3;
        } else if (char === "<" && /[a-zA-Z/]/.test(part[i + 1] ?? "")) state = "tag";
      } else if (state === "comment") {
        if (part.startsWith("-->", i)) {
          state = "text";
          i += 2;
        }
      } else if (state === "tag") {
        if (char === '"') state = "double";
        else if (char === "'") state = "single";
        else if (char === ">") state = "text";
      } else if (state === "double" ? char === '"' : char === "'") state = "tag";
      if (char.trim()) previous = char;
    }
    if (index === strings.length - 1) break;
    if (state === "comment") throw new SyntaxError("html: interpolation inside an HTML comment");
    if (state === "tag" && previous === "=") throw new SyntaxError("html: attribute values with interpolations must be quoted");
    kinds.push(state === "text" ? "text" : state === "tag" ? "tag" : "attribute");
  }
  return kinds;
}

function markupFor(strings, kinds) {
  let markup = strings[0];
  for (let index = 0; index < kinds.length; index += 1) {
    const kind = kinds[index];
    if (kind === "text") markup += `<!--nwslot:${index}-->`;
    else if (kind === "tag") markup += ` __nwslot_${index}__ `;
    else markup += `__nwslot_${index}__`;
    markup += strings[index + 1];
  }
  return markup;
}

function parsed(strings, svg, doc) {
  let entry = prepared.get(strings);
  if (!entry) {
    entry = { markup: markupFor(strings, slotKinds(strings)), html: new WeakMap(), svg: new WeakMap() };
    prepared.set(strings, entry);
  }
  const byDocument = svg ? entry.svg : entry.html;
  let template = byDocument.get(doc);
  if (!template) {
    template = doc.createElement("template");
    template.innerHTML = svg ? `<svg xmlns="${SVG_NS}">${entry.markup}</svg>` : entry.markup;
    byDocument.set(doc, template);
  }
  return template;
}

/* ---------- Instantiation ---------- */

function instantiate(template, svg, doc) {
  const { strings, values } = template;
  const fragment = doc.importNode(parsed(strings, svg, doc).content, true);
  const walker = doc.createTreeWalker(fragment, SHOW_ELEMENT_TEXT_COMMENT);
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const node of nodes) {
    if (node.nodeType === COMMENT) fillTextSlot(node, values, doc);
    else if (node.nodeType === TEXT) fillRawTextSlots(node, values);
    else if (node.nodeType === ELEMENT) fillAttributeSlots(node, values);
  }
  if (!svg) return fragment;
  const unwrapped = doc.createDocumentFragment();
  unwrapped.append(...fragment.firstChild.childNodes);
  return unwrapped;
}

function fillTextSlot(comment, values, doc) {
  const match = TEXT_SLOT.exec(comment.data);
  if (!match) return;
  const parent = comment.parentNode;
  if (NO_SLOT_ELEMENTS.has(parent?.localName?.toLowerCase())) {
    throw new TypeError(`html: refusing to interpolate inside <${parent.localName}>`);
  }
  const inSvg = parent?.namespaceURI === SVG_NS && parent.localName !== "foreignObject";
  comment.replaceWith(toNode(values[Number(match[1])], inSvg, doc));
}

/**
 * Inside <textarea> and <title> the parser keeps a slot comment as literal text; the value stays text there too. In
 * <script>, <style>, and other raw-text elements the text would be code, so a slot there is refused.
 */
function fillRawTextSlots(node, values) {
  if (!node.data.includes("<!--nwslot:")) return;
  const parent = node.parentNode?.localName?.toLowerCase() ?? "";
  if (!RCDATA_ELEMENTS.has(parent)) throw new TypeError(`html: refusing to interpolate inside <${parent}>`);
  node.data = node.data.replace(TEXT_SLOT_LITERAL, (_, index) => textValue(values[Number(index)], `<${parent}>`));
}

function fillAttributeSlots(element, values) {
  const hasSlot = [...element.attributes].some((attribute) => TAG_SLOT.test(attribute.name) || attribute.value.includes("__nwslot_"));
  if (hasSlot && NO_SLOT_ELEMENTS.has(element.localName.toLowerCase())) {
    throw new TypeError(`html: refusing to interpolate into <${element.localName}>`);
  }
  for (const attribute of [...element.attributes]) {
    const tag = TAG_SLOT.exec(attribute.name);
    if (tag) {
      element.removeAttribute(attribute.name);
      const value = values[Number(tag[1])];
      if (value instanceof BooleanAttribute) element.setAttribute(value.name, "");
      else if (value !== null && value !== undefined && value !== false && value !== "") {
        throw new TypeError("only flag() can be interpolated in tag position");
      }
      continue;
    }
    if (!attribute.value.includes("__nwslot_")) continue;
    const name = attribute.name.toLowerCase();
    if (name.startsWith("on") || CODE_ATTRIBUTES.has(name)) throw new TypeError(`html: refusing to interpolate into ${name}`);
    const where = `an attribute value (${name} on <${element.localName}>)`;
    const value = attribute.value.replace(ATTRIBUTE_SLOT, (_, index) => textValue(values[Number(index)], where));
    if (URL_ATTRIBUTES.has(name) && !isSafeUrl(value)) element.removeAttributeNode(attribute);
    else attribute.value = value;
  }
}
