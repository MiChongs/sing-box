"use client";

import {
  SearchDialog,
  SearchDialogClose,
  SearchDialogContent,
  SearchDialogHeader,
  SearchDialogIcon,
  SearchDialogInput,
  SearchDialogList,
  SearchDialogOverlay,
  type SharedProps,
} from "fumadocs-ui/components/dialog/search";
import { experimental_useSearch as useSearch } from "fumadocs-core/search/client";
import { useMemo } from "react";
import { assetUrl } from "@/lib/shared";

async function loadIndex(lang: string) {
  const url = assetUrl(`/${lang}/search.bin`);
  const [{ createSearch }, response] = await Promise.all([
    import("@/lib/search"),
    fetch(url),
  ]);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  const data = response.body!.pipeThrough(new DecompressionStream("gzip"));
  return createSearch(await new Response(data).json());
}

export default function DefaultSearchDialog({
  lang,
  ...props
}: SharedProps & { lang: string }) {
  const run = useMemo(() => {
    let index: ReturnType<typeof loadIndex> | undefined;
    return async (query: string) => {
      index ??= loadIndex(lang).catch((error) => {
        index = undefined;
        throw error;
      });
      return (await index).search(query);
    };
  }, [lang]);
  const search = useSearch(run);

  return (
    <SearchDialog {...search} {...props}>
      <SearchDialogOverlay />
      <SearchDialogContent>
        <SearchDialogHeader>
          <SearchDialogIcon />
          <SearchDialogInput />
          <SearchDialogClose />
        </SearchDialogHeader>
        <SearchDialogList />
      </SearchDialogContent>
    </SearchDialog>
  );
}
