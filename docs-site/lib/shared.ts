export const appName = "sing-box (xiaobaf14g)";
export const docsRoute = "/docs";
// The site is served by GitHub Pages under the repository path.
export const site = "https://michongs.github.io";
export const basePath = "/sing-box";
export const gitConfig = {
  user: "MiChongs",
  repo: "sing-box",
  branch: "xiaobaf14g-testing",
};

const revision = process.env.GITHUB_SHA?.slice(0, 12);

// withBase prefixes a site-absolute path with the base path.
export function withBase(path: string) {
  return basePath + path;
}

export function assetUrl(path: string) {
  path = withBase(path);
  return revision ? `${path}?v=${revision}` : path;
}
