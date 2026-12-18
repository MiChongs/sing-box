import type { Element } from "hast";
import { fromHtmlIsomorphic } from "hast-util-from-html-isomorphic";
import { SKIP, visit } from "unist-util-visit";
import type { ArticleData } from "../lib/articles";
import { pageUrl } from "../lib/navigation";
import type { SearchPage } from "../lib/search";

function text(node: Element): string {
  let content = "";
  for (const child of node.children) {
    if (child.type === "text") content += child.value;
    else if (
      child.type === "element" &&
      child.tagName !== "ol" &&
      child.tagName !== "ul"
    )
      content += text(child);
  }
  return content;
}

function table(node: Element) {
  const rows: string[][] = [];
  visit(node, "element", (row) => {
    if (row.tagName !== "tr") return;
    rows.push(
      row.children
        .filter((cell) => cell.type === "element")
        .map((cell) => text(cell).trim()),
    );
    return SKIP;
  });
  return rows;
}

function blocks(html: string) {
  const result: SearchPage["blocks"] = [];
  const root = fromHtmlIsomorphic(html, { fragment: true });
  visit(root, "element", (node, _, parent) => {
    if (node.tagName === "table") {
      result.push(table(node));
      return SKIP;
    }
    if (/^h[1-6]$/.test(node.tagName)) {
      result.push({
        id: String(node.properties.id),
        content: text(node).trim(),
      });
      return SKIP;
    }
    if (
      node.tagName === "p" &&
      parent?.type === "element" &&
      parent.tagName === "li"
    )
      return SKIP;
    if (node.tagName === "li" || node.tagName === "p") {
      const content = text(node).trim();
      if (content) result.push(content);
    }
  });
  return result;
}

export async function writeSearchIndex(
  out: string,
  lang: string,
  articles: Record<string, ArticleData>,
) {
  const pages: SearchPage[] = Object.entries(articles).map(
    ([slug, article]) => ({
      url: pageUrl(slug.split("/"), lang),
      title: article.title,
      description: article.description,
      blocks: blocks(article.html),
    }),
  );
  await Bun.write(
    `${out}/${lang}/search.bin`,
    Bun.gzipSync(JSON.stringify(pages), { level: 9 }),
  );
}
