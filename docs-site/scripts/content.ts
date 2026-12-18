import { readFileSync } from "node:fs";
import type { ArticleData } from "../lib/articles";

export const schema = "../docs/schema.json";

export function original(path: string) {
  return path === "changelog.md" ? path : "content/docs/" + path;
}

export function readPage(file: string) {
  const source = readFileSync(file, "utf8");
  const front = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(source);
  if (!front) throw new Error(`Missing front matter: ${file}`);
  const data = Bun.YAML.parse(front[1]) as Omit<ArticleData, "html">;
  return { ...data, markdown: source.slice(front[0].length) };
}
