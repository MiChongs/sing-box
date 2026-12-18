import { mkdir, readdir, writeFile } from "node:fs/promises";
import { getSlugs } from "fumadocs-core/source";
import { i18n } from "../lib/i18n";
import { readPage, original } from "./content";
import { translations } from "./translations";

async function markdownFiles(directory: string) {
  return (await readdir(directory, { recursive: true }))
    .map((entry) => entry.replaceAll("\\", "/"))
    .filter((entry) => /\.mdx?$/.test(entry))
    .sort();
}

const files = new Set(await markdownFiles("content/docs"));
files.add("changelog.md");
const pages = [...files].sort().map((path) => {
  const slugs = getSlugs(path);
  const { title } = readPage(original(path));
  return { path, slugs, key: slugs.join("/"), title };
});

const translated = new Map<string, Set<string>>();
for (const lang of i18n.languages) translated.set(lang, new Set());
for (const file of await markdownFiles("content/translations")) {
  const match = /^(.*)\.([^.]+)\.mdx?$/.exec(file);
  if (!match || !translated.has(match[2]))
    throw new Error(`Invalid locale in ${file}`);
  translated.get(match[2])!.add(getSlugs(match[1] + ".mdx").join("/"));
}

const availability: Record<string, { missing: string[] }> = {};
for (const [lang, keys] of translated) {
  if (lang === i18n.defaultLanguage) continue;
  availability[lang] = {
    missing: pages
      .filter(({ key }) => key && !keys.has(key))
      .map(({ key }) => key),
  };
}

const meta = {
  locales: i18n.languages.map((locale) => ({
    locale,
    name: translations.get(locale)?.displayName ?? "English",
  })),
  hasHome: i18n.languages.filter(
    (lang) => lang === i18n.defaultLanguage || translated.get(lang)!.has(""),
  ),
  availability,
};

await mkdir(".source/locales", { recursive: true });
await writeFile(".source/locales/meta.json", JSON.stringify(meta));
await writeFile(".source/locales/pages.json", JSON.stringify(pages));
