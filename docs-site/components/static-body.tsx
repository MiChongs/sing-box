"use client";
import { Fragment, jsx, jsxs } from "react/jsx-runtime";
import {
  Children,
  isValidElement,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { fromHtmlIsomorphic } from "hast-util-from-html-isomorphic";
import { toJsxRuntime } from "hast-util-to-jsx-runtime";
import { Tabs, Tab } from "fumadocs-ui/components/tabs";
import { Callout, type CalloutType } from "fumadocs-ui/components/callout";
import mdx from "fumadocs-ui/mdx";
import { fieldComponents } from "./field-badge";
import { formatConfiguration } from "../lib/configuration";
import { PasswordGenerator } from "./password-generator";
import type { Label } from "../lib/labels";

function Code({ children }: { children?: ReactNode }) {
  const [highlighted, setHighlighted] = useState<ReactNode>();
  useEffect(() => {
    if (!isValidElement<{ className?: string; children?: string }>(children))
      return;
    const lang = children.props.className?.replace(/^language-/, "");
    const code = children.props.children;
    if (!lang || !code) return;
    let active = true;
    void import("./highlight")
      .then(({ highlight }) => highlight(code, lang))
      .then((rendered) => {
        if (active) setHighlighted(rendered);
      })
      .catch(() => {
        /* The original code remains readable if the optional highlighter fails to load. */
      });
    return () => {
      active = false;
    };
  }, [children]);
  return <mdx.pre>{highlighted ?? children}</mdx.pre>;
}

function Panels({ children }: { children?: ReactNode }) {
  const panels = Children.toArray(children).filter((node) =>
    isValidElement<{ "data-tab": string; children: ReactNode }>(node),
  );
  const items = panels.map((panel) => panel.props["data-tab"]);
  return (
    <Tabs items={items}>
      {panels.map((panel, i) => (
        <Tab key={items[i]} value={items[i]}>
          {panel.props.children}
        </Tab>
      ))}
    </Tabs>
  );
}

export function StaticBody({
  html,
  label,
  section,
}: {
  html: string;
  section: string | undefined;
  label: (key: Label) => string;
}) {
  return useMemo(() => {
    const tree = fromHtmlIsomorphic(html, { fragment: true });
    if (section === "configuration") formatConfiguration(tree, label);
    return toJsxRuntime(tree, {
      Fragment,
      jsx,
      jsxs,
      components: {
        ...mdx,
        h2: section === "changelog" ? "h2" : mdx.h2,
        ...fieldComponents,
        pre: Code,
        aside: (props: {
          children?: ReactNode;
          "data-type"?: CalloutType;
          "data-title"?: string;
        }) => (
          <Callout type={props["data-type"]} title={props["data-title"]}>
            {props.children}
          </Callout>
        ),
        section: Panels,
        div: (props: { children?: ReactNode; "data-password"?: string }) =>
          props["data-password"] !== undefined ? (
            <PasswordGenerator
              dual={props["data-password"] === "true"}
              refresh={label("Refresh")}
              password={label("Generate Password")}
              other={label("Other ciphers")}
            />
          ) : (
            <div {...props} />
          ),
      },
    });
  }, [html, label, section]);
}
