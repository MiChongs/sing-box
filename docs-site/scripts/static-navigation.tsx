import { writeFile } from "node:fs/promises";
import type * as PageTree from "fumadocs-core/page-tree";
import { renderToStaticMarkup } from "react-dom/server";
import { Home } from "../components/home";
import type { LocaleData } from "../lib/articles";
import { direction } from "../lib/i18n";
import { locales, pageUrl } from "../lib/navigation";
import { appName, assetUrl, site, withBase } from "../lib/shared";

function navigationLabels({ ui }: LocaleData) {
  return {
    contents:
      ui["Table of Contents(inline table of contents)"] ?? "Table of Contents",
    language: ui["Language(language switcher)"] ?? "Language",
  };
}

function Header({ lang, locale }: { lang: string; locale: LocaleData }) {
  const { contents, language } = navigationLabels(locale);
  return (
    <nav className="static-nav">
      <a href={pageUrl([], lang) + "/"}>{appName}</a>
      <a href={withBase(`/${lang}/`)}>{contents}</a>
      <a href={withBase(`/${lang}/#languages`)}>{language}</a>
    </nav>
  );
}

export function staticNavigation(
  lang: string,
  locale: LocaleData,
  home: boolean,
) {
  return renderToStaticMarkup(
    <>
      <Header lang={lang} locale={locale} />
      {home && <Home lang={lang} label={(key) => locale.labels[key]} />}
    </>,
  );
}

function Contents({ nodes }: { nodes: PageTree.Node[] }) {
  return (
    <ul>
      {nodes.map((node) => {
        const page =
          node.type === "page" ? node : node.type === "folder" && node.index;
        return (
          <li key={node.$id}>
            {page ? <a href={page.url + "/"}>{node.name}</a> : node.name}
            {node.type === "folder" && <Contents nodes={node.children} />}
          </li>
        );
      })}
    </ul>
  );
}

export async function writeDirectory(
  out: string,
  lang: string,
  locale: LocaleData,
) {
  const { contents, language } = navigationLabels(locale);
  const html = renderToStaticMarkup(
    <html lang={lang} dir={direction(lang)}>
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{`${contents} · ${appName}`}</title>
        <link rel="canonical" href={`${site}${withBase(`/${lang}/`)}`} />
        <link rel="icon" href={assetUrl("/icon.svg")} />
        <link rel="stylesheet" href={assetUrl("/assets/app.css")} />
      </head>
      <body>
        <Header lang={lang} locale={locale} />
        <main className="directory">
          <h1>{contents}</h1>
          <Contents nodes={locale.tree.children} />
          <h2 id="languages">{language}</h2>
          <nav>
            {locales.map(({ locale, name }) => (
              <a
                key={locale}
                href={pageUrl([], locale) + "/"}
                lang={locale}
                dir={direction(locale)}
              >
                {name}
              </a>
            ))}
          </nav>
        </main>
      </body>
    </html>,
  );
  await writeFile(`${out}/${lang}/index.html`, "<!doctype html>\n" + html);
}
