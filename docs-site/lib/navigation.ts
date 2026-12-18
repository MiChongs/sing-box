import { createGetUrl } from "fumadocs-core/source";
import { i18n } from "./i18n";
import { docsRoute, withBase } from "./shared";
import meta from "@/.source/locales/meta.json";

const getUrl = createGetUrl(docsRoute, i18n);
export const languagesWithHome = new Set(meta.hasHome);
export const locales = meta.locales;
const missing = new Map(
  Object.entries(meta.availability).map(([lang, entry]) => [
    lang,
    new Set<string>(entry.missing),
  ]),
);

export function hasTranslation(slugs: string[], locale: string) {
  return !missing.get(locale)?.has(slugs.join("/"));
}

export function pageUrl(slugs: string[], locale = i18n.defaultLanguage) {
  return withBase(
    getUrl(slugs, hasTranslation(slugs, locale) ? locale : i18n.defaultLanguage),
  );
}
