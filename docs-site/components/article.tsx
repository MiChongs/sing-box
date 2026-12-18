import { slug as headingId } from "github-slugger";
import { lazy, Suspense, useLayoutEffect, useMemo } from "react";
import { useLocation } from "react-router";
import { decodeHTML } from "entities";
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from "fumadocs-ui/layouts/notebook/page";
import { Home } from "./home";
import { StaticBody } from "./static-body";
import type { ArticleData } from "@/lib/articles";
import type { Label } from "@/lib/labels";

const VersionSearch = lazy(() => import("./version-search"));

export function Article({
  lang,
  slug,
  article,
  label,
}: {
  lang: string;
  slug: string[];
  article: ArticleData;
  label: (key: Label) => string;
}) {
  const changelog = slug[0] === "changelog";
  const headings = useMemo(
    () =>
      Array.from(
        article.html.matchAll(
          changelog
            ? /<(h2|h3|data) id="([^"]+)"(?:>| value=")([^"<]+)/g
            : /<(h\d) id="([^"]+)">([\s\S]*?)<\/\1>/g,
        ),
        ([, tag, id, text]) => ({
          depth: tag === "data" ? 3 : Number(tag[1]),
          url: "#" + decodeHTML(id),
          title: decodeHTML(text.replace(/<[^>]*>/g, "")),
        }),
      ),
    [article, changelog],
  );
  const home = slug.length === 0;
  const configuration = slug[0] === "configuration";
  const toc = useMemo(
    () => (changelog ? headings.filter((item) => item.depth === 2) : headings),
    [changelog, headings],
  );
  const location = useLocation();
  useLayoutEffect(() => {
    if (!changelog || !location.hash) return;
    const target = document.getElementById(location.hash.slice(1));
    let group = target?.closest("details");
    while (group) {
      group.open = true;
      group = group.parentElement?.closest("details");
    }
  }, [changelog, location]);
  const titleId = headingId(article.title);
  const title = (
    <DocsTitle
      id={toc.some((item) => item.url === "#" + titleId) ? undefined : titleId}
    >
      {article.title}
    </DocsTitle>
  );
  return (
    <DocsPage
      toc={toc}
      tableOfContent={{ single: changelog }}
      full={article.full}
      breadcrumb={{ enabled: !home }}
      footer={{ enabled: !home }}
    >
      {home ? (
        <Home lang={lang} label={label} />
      ) : (
        <>
          {changelog ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              {title}
              <Suspense>
                <VersionSearch
                  versions={headings.filter((item) => item.depth === 3)}
                  label={label}
                />
              </Suspense>
            </div>
          ) : (
            title
          )}
          <DocsDescription>{article.description}</DocsDescription>
        </>
      )}
      <DocsBody className={configuration ? "configuration" : undefined}>
        <StaticBody html={article.html} label={label} section={slug[0]} />
      </DocsBody>
    </DocsPage>
  );
}
