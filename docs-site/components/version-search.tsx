import { Combobox } from "@base-ui/react/combobox";
import { T } from "@fuma-translate/react";
import { Search } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";
import type { Label } from "@/lib/labels";
import { releaseTime } from "@/lib/release-time";

interface Version {
  title: string;
  url: string;
}

export default function VersionSearch({
  versions,
  label,
}: {
  versions: Version[];
  label: (key: Label) => string;
}) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const term = query.trim().toLowerCase().replace(/^v/, "");
  const matches = versions
    .filter((v) => v.title.includes(term))
    .sort(
      (a, b) =>
        Number(b.title === term) - Number(a.title === term) ||
        Number(a.title.includes("-")) - Number(b.title.includes("-")),
    );
  return (
    <Combobox.Root<Version>
      items={matches}
      filter={null}
      itemToStringLabel={(v) => v.title}
      autoHighlight
      value={null}
      inputValue={query}
      onInputValueChange={setQuery}
      onOpenChange={(open) => {
        if (!open) setQuery("");
      }}
      onValueChange={(version) => {
        if (version) void navigate(version.url);
      }}
    >
      <Combobox.InputGroup className="flex h-9 max-w-[48%] items-center gap-2 rounded-lg border px-2.5 text-sm text-fd-muted-foreground focus-within:border-fd-primary">
        <Search className="size-4 shrink-0" />
        <Combobox.Input
          placeholder={label("Find version")}
          aria-label={label("Find version")}
          className="w-32 min-w-0 text-fd-foreground outline-none placeholder:text-fd-muted-foreground"
        />
      </Combobox.InputGroup>
      <Combobox.Portal>
        <Combobox.Positioner align="end" sideOffset={5} className="z-50">
          <Combobox.Popup className="max-h-[min(20rem,var(--available-height))] w-64 overflow-auto rounded-lg border bg-fd-popover p-1 text-sm text-fd-popover-foreground shadow-lg empty:hidden">
            <Combobox.Empty className="p-3 text-center text-fd-muted-foreground empty:p-0">
              <T text="No results found" note="search dialog" />
            </Combobox.Empty>
            <Combobox.List>
              {(version: Version, index: number) => {
                const time = releaseTime(version.title);
                return (
                  <Combobox.Item
                    key={version.url}
                    index={index}
                    value={version}
                    className="flex cursor-pointer items-center justify-between gap-3 rounded-md px-2.5 py-2 data-highlighted:bg-fd-accent data-highlighted:text-fd-primary"
                  >
                    <div className="min-w-0">
                      <bdi>{version.title}</bdi>
                      {!version.title.includes("/") && (
                        <small className="block truncate text-fd-muted-foreground">
                          {label(
                            version.title.includes("-")
                              ? "Pre-release"
                              : "Stable",
                          )}
                        </small>
                      )}
                    </div>
                    {time && (
                      <time
                        dateTime={time.iso}
                        dir="ltr"
                        className="shrink-0 text-right text-xs leading-5 text-fd-muted-foreground tabular-nums"
                      >
                        {time.date}
                        <br />
                        {time.utc}
                      </time>
                    )}
                  </Combobox.Item>
                );
              }}
            </Combobox.List>
          </Combobox.Popup>
        </Combobox.Positioner>
      </Combobox.Portal>
    </Combobox.Root>
  );
}
