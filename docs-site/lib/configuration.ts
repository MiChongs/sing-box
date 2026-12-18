import type { Element, Root, RootContent } from "hast";
import { h } from "hastscript";
import { visit } from "unist-util-visit";
import type { Label } from "./labels";

type Translate = (key: Label) => string;
const fieldName = /^\$?[a-z][a-z0-9_.]*$/;
const changes = new Map<string, Label>([
  ["➕", "Added"],
  ["✨", "Changed"],
  ["⚠", "Changed"],
  ["⏳", "Deprecated"],
  ["🗑", "Removed"],
]);

function text(node: Element) {
  const [child] = node.children;
  if (node.children.length === 1 && child.type === "text") return child.value;
}

function infoTitle(node: RootContent) {
  if (
    node.type === "element" &&
    node.tagName === "aside" &&
    node.properties.dataType === "info"
  )
    return node.properties.dataTitle;
}

function fieldCode(name: string) {
  return h(
    "code",
    name
      .split(/(?<=[_.])/)
      .flatMap((part, i) => (i ? [h("wbr"), part] : [part])),
  );
}

function changeList(list: Element, label: Translate) {
  const groups = new Map<Label, Element[]>();
  for (const item of list.children) {
    if (item.type === "text" && !item.value.trim()) continue;
    if (
      item.type !== "element" ||
      item.tagName !== "li" ||
      item.children.length !== 2
    )
      return;
    const [prefix, link] = item.children;
    if (
      prefix.type !== "text" ||
      link.type !== "element" ||
      link.tagName !== "a"
    )
      return;
    const kind = changes.get(prefix.value.trim().replace("\ufe0f", ""));
    if (!kind) return;
    if (!groups.has(kind)) groups.set(kind, []);
    groups.get(kind)!.push(link);
  }
  if (!groups.size) return;
  return h(
    "dl",
    Array.from(groups, ([key, links]) =>
      h(
        "div",
        h("dt", { className: key.toLowerCase() }, label(key)),
        h("dd", links),
      ),
    ),
  );
}

export function formatConfiguration(tree: Root, label: Translate) {
  const badges = new Map([
    [label("Client only"), "client"],
    [label("Server only"), "server"],
    [label("Required"), "required"],
  ]);
  const blocks: RootContent[] = [];
  let field: Element | undefined;
  let history: Element | undefined;
  for (const node of tree.children) {
    if (node.type === "text" && !node.value.trim()) continue;
    const title = infoTitle(node);
    if (typeof title === "string" && "children" in node) {
      const body = node.children.filter(
        (child) => child.type !== "text" || child.value.trim(),
      );
      if (!body.length && field) {
        field.children.push(h("span.since", title));
        continue;
      }
      const [list] = body;
      if (
        body.length === 1 &&
        list.type === "element" &&
        list.tagName === "ul"
      ) {
        const entries = changeList(list, label);
        if (entries) {
          if (!history) {
            history = h("div.config-changes.not-prose");
            blocks.push(history);
          }
          history.children.push(
            h(
              "details",
              { open: !history.children.length },
              h("summary", title),
              entries,
            ),
          );
          field = undefined;
          continue;
        }
      }
    }
    history = undefined;
    if (
      node.type === "element" &&
      node.tagName === "p" &&
      node.children.length === 1
    ) {
      const [strong] = node.children;
      const value =
        strong.type === "element" &&
        strong.tagName === "strong" &&
        text(strong);
      if (value) {
        const kind = badges.get(value);
        const badge = kind
          ? h("field-badge", { kind }, value)
          : h("span", value);
        if (field) {
          if (kind === "client" || kind === "server")
            field.children.unshift(badge);
          else field.children.push(badge);
          continue;
        }
        if (kind) node.children = [badge];
      }
    }
    field = undefined;
    if (node.type === "element" && /^h[3-5]$/.test(node.tagName)) {
      const names = text(node)?.split(/,\s*/);
      if (
        names?.every(
          (name) =>
            fieldName.test(name) ||
            (node.tagName === "h3" && /^[a-z]+(?:-[a-z]+)+$/.test(name)),
        )
      ) {
        node.properties.className = ["config-field"];
        const codes = names.map(fieldCode);
        field = h("span.field-meta");
        node.children = [h("span.field-names", codes), field];
      }
    }
    blocks.push(node);
  }
  tree.children = blocks;
  visit(tree, "element", (node) => {
    if (node.tagName !== "a") return;
    const name = text(node);
    const href = node.properties.href;
    if (
      name &&
      fieldName.test(name) &&
      typeof href === "string" &&
      (href.startsWith("#") || href.includes("/configuration/"))
    )
      node.children = [fieldCode(name)];
  });
}
