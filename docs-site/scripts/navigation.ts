import {
  loader,
  PathUtils,
  type PageData,
  type MetaData,
  type StaticSource,
  type VirtualFile,
} from "fumadocs-core/source";
import type * as PageTree from "fumadocs-core/page-tree";
import { i18n } from "../lib/i18n";
import { docsRoute } from "../lib/shared";
import { pageUrl } from "../lib/navigation";
import navigation from "../lib/navigation.json";

type NavEntry = {
  title?: string;
  root?: boolean;
  pages: string[];
};

export function createLocaleLoader<Data extends PageData>(
  lang: string,
  files: VirtualFile<{ pageData: Data; metaData: MetaData }>[],
  labels: Record<string, string>,
) {
  const navMeta: VirtualFile<{ pageData: Data; metaData: MetaData }>[] =
    Object.entries(navigation as Record<string, NavEntry>).map(
      ([folder, item]) => ({
        type: "meta" as const,
        path: PathUtils.joinPath(folder, `meta.${lang}.json`),
        data: {
          pages: item.pages,
          root: item.root,
          title: item.title ? (labels[item.title] ?? item.title) : "sing-box",
        },
      }),
    );
  const sourceInput: StaticSource<{
    pageData: Data;
    metaData: MetaData;
  }> = {
    files: [...files, ...navMeta],
  };
  return loader({
    baseUrl: docsRoute,
    url: pageUrl,
    i18n: {
      defaultLanguage: i18n.defaultLanguage,
      languages:
        lang === i18n.defaultLanguage
          ? [i18n.defaultLanguage]
          : [i18n.defaultLanguage, lang],
    },
    source: sourceInput,
    pageTree: {
      transformers: [
        {
          root(node) {
            const homeChildren: PageTree.Node[] = [];
            const sections: PageTree.Node[] = [];
            for (const child of node.children) {
              if (child.type === "folder" && child.root) {
                sections.push(child);
              } else {
                homeChildren.push(child);
              }
            }
            if (homeChildren.length > 0) {
              const homeFolder: PageTree.Folder = {
                type: "folder",
                $id: `${this.locale ?? lang}:home`,
                name: labels.Home ?? "Home",
                root: true,
                children: homeChildren,
              };
              node.children = [homeFolder, ...sections];
            }
            return node;
          },
        },
      ],
    },
  });
}
