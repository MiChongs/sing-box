import type { BaseLayoutProps, LayoutTab } from "fumadocs-ui/layouts/shared";
import type * as PageTree from "fumadocs-core/page-tree";
import { appName, docsRoute, gitConfig, withBase } from "./shared";

export function baseOptions(locale: string): BaseLayoutProps {
  return {
    nav: {
      title: (
        <>
          <img src={withBase("/icon.svg")} alt="" width={25} height={28} />
          {appName}
        </>
      ),
      url: withBase(`/${locale}${docsRoute}`),
    },
    githubUrl: `https://github.com/${gitConfig.user}/${gitConfig.repo}`,
  };
}

function firstPageUrl(nodes: PageTree.Node[]): string | undefined {
  for (const node of nodes) {
    if (node.type === "page") return node.url;
    if (node.type === "folder") {
      if (node.index) return node.index.url;
      const nested = firstPageUrl(node.children);
      if (nested) return nested;
    }
  }
}

export function getSectionTabs(tree: PageTree.Root): LayoutTab[] {
  const tabs: LayoutTab[] = [];
  for (const node of tree.children) {
    if (node.type !== "folder" || !node.root) continue;
    const url = node.index?.url ?? firstPageUrl(node.children);
    if (!url) continue;
    tabs.push({
      title: node.name,
      icon: node.icon,
      description: node.description,
      url,
      $folder: node,
    });
  }
  return tabs;
}
