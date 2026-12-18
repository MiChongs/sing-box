import { readPage, original } from "./content";
import { mkdir, writeFile } from "node:fs/promises";
import { renderToStaticMarkup } from "react-dom/server";
import { llms } from "fumadocs-core/source";
import Mermaid from "../components/mermaid";
import { i18n } from "../lib/i18n";
import labels from "../lib/labels.json";
import { createLocaleLoader } from "./navigation";
import { hasTranslation, languagesWithHome } from "../lib/navigation";
import type { ArticleData, LocaleData } from "../lib/articles";
import { renderMarkdown, resolveLinks } from "./markdown";
import { translations } from "./translations";
import pages from "../.source/locales/pages.json";
import { pageHTML } from "./html";
import { basePath } from "../lib/shared";
import { staticNavigation, writeDirectory } from "./static-navigation";
import { createChangelog } from "./changelog";
import { writeSearchIndex } from "./search";

function diagram(chart: string) {
  return renderToStaticMarkup(<Mermaid chart={chart} />);
}

const renderChangelog = createChangelog(
  renderMarkdown(readPage("changelog.md").markdown, "", new Map(), diagram),
);

export async function renderLocale(out: string, lang: string) {
  const strings = { ...labels.en, ...labels[lang as keyof typeof labels] };
  const files = pages.map(({ path, slugs, title }) => {
    const base = { type: "page" as const, path, locale: lang };
    if (!hasTranslation(slugs, lang))
      return {
        ...base,
        data: {
          title: strings[title as keyof typeof strings] ?? title,
          markdown: "",
        },
      };
    const english =
      lang === i18n.defaultLanguage ||
      (!slugs.length && !languagesWithHome.has(lang));
    const file = english
      ? original(path)
      : "content/translations/" + path.replace(/\.(mdx?)$/, "." + lang + ".$1");
    return { ...base, data: readPage(file) };
  });
  const source = createLocaleLoader(lang, files, strings);
  const aliases = new Map<string, string>();
  const articles = source
    .getPages(lang)
    .filter((page) => hasTranslation(page.slugs, lang))
    .map((page) => ({
      page,
      html: renderMarkdown(page.data.markdown, page.url, aliases, diagram),
    }));
  const locale: LocaleData = {
    tree: source.getPageTree(lang),
    labels: strings,
    ui: translations.get(lang),
  };
  const directory = out + "/" + lang;
  await mkdir(directory, { recursive: true });
  const header = staticNavigation(lang, locale, false);
  const home = staticNavigation(lang, locale, true);
  const index: Record<string, ArticleData> = {};
  await Promise.all(
    articles.map(async ({ page, html }) => {
      const { url, data, slugs } = page;
      const article: ArticleData = {
        title: data.title,
        full: data.full,
        description: slugs.length
          ? data.description
          : strings["The universal proxy platform."],
        html: resolveLinks(html, lang, aliases),
      };
      index[slugs.join("/")] = article;
      const dir = out + url.slice(basePath.length);
      const isHome = slugs.length === 0;
      const htmlPage = pageHTML(
        lang,
        url,
        slugs[0] === "changelog"
          ? { ...article, html: renderChangelog(article.html, strings) }
          : article,
        isHome ? home : header,
        isHome,
      );
      await mkdir(dir, { recursive: true });
      await writeFile(dir + "/index.html", htmlPage);
    }),
  );
  await Promise.all([
    writeFile(directory + "/navigation.json", JSON.stringify(locale)),
    writeDirectory(out, lang, locale),
    writeSearchIndex(out, lang, index),
  ]);
  if (lang === i18n.defaultLanguage) {
    const docs = llms(source, {
      renderPage: (page) =>
        "# " +
        page.data.title +
        " (" +
        page.url +
        ")\n\n" +
        page.data.markdown.trim(),
    });
    await writeFile(out + "/llms.txt", docs.index(lang));
    await writeFile(out + "/llms-full.txt", await docs.full(lang));
  }
  return articles.map(({ page }) => page.url + "/");
}
