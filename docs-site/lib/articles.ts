import { decodeHTML } from "entities";
import type * as PageTree from "fumadocs-core/page-tree";
import type { Label } from "./labels";

export interface ArticleData {
  title: string;
  description?: string;
  full?: boolean;
  html: string;
}

export interface LocaleData {
  tree: PageTree.Root;
  labels: Record<Label, string>;
  ui: Record<string, string>;
}

export function excerpt(article: ArticleData) {
  if (article.description) return article.description;
  const content = article.html.replace(
    /<(aside|pre)\b[^>]*>[\s\S]*?<\/\1>/g,
    "",
  );
  const intro = content
    .split(/<h[1-6]\b/, 1)[0]
    .match(/<p>([\s\S]*?)<\/p>/)?.[1];
  const headings = content.matchAll(/<h[2-4]\b[^>]*>(.*?)<\/h[2-4]>/g);
  const summary =
    intro ??
    Array.from(headings, ([, text]) => text)
      .slice(0, 6)
      .join(" · ");
  const text = decodeHTML(summary.replace(/<[^>]+>/g, ""))
    .replace(/\s+/g, " ")
    .trim();
  return Array.from(text || article.title)
    .slice(0, 160)
    .join("");
}
