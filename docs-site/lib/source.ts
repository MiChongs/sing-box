import type { ArticleData, LocaleData } from "./articles";
import type { Label } from "./labels";
import { assetUrl } from "./shared";

const locales = new Map<string, LocaleData>();

async function loadLocale(lang: string) {
  const cached = locales.get(lang);
  if (cached) return cached;
  const response = await fetch(assetUrl(`/${lang}/navigation.json`));
  if (!response.ok) throw new Error(`${response.url}: ${response.status}`);
  const data: LocaleData = await response.json();
  locales.set(lang, data);
  return data;
}

function readArticle(doc: Document): ArticleData {
  const article = doc.querySelector("main > article")!;
  return {
    title:
      doc.querySelector("main > h1")?.textContent ?? doc.title.split(" · ")[0],
    description: doc.querySelector("main > p")?.textContent,
    full: article.hasAttribute("data-full"),
    html: article.innerHTML,
  };
}

async function fetchArticle(path: string, signal: AbortSignal) {
  const response = await fetch(path, { signal });
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  return readArticle(
    new DOMParser().parseFromString(await response.text(), "text/html"),
  );
}

const initialPath = location.pathname;
const initialArticle = readArticle(document);

export async function loadPage(lang: string, request: Request) {
  const path = new URL(request.url).pathname.replace(/\/?$/, "/");
  const [locale, article] = await Promise.all([
    loadLocale(lang),
    path === initialPath ? initialArticle : fetchArticle(path, request.signal),
  ]);
  return {
    locale: { ...locale, lang, label: (key: Label) => locale.labels[key] },
    article,
  };
}
