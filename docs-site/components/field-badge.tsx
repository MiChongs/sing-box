import { Asterisk, Monitor, Server } from "lucide-react";
import type { ReactNode } from "react";

const icons = { client: Monitor, server: Server, required: Asterisk };

function FieldBadge({
  kind,
  children,
}: {
  kind: keyof typeof icons;
  children?: ReactNode;
}) {
  const Icon = icons[kind];
  return (
    <span className={`field-badge ${kind}`}>
      <Icon aria-hidden size={14} />
      {children}
    </span>
  );
}

export const fieldComponents = { "field-badge": FieldBadge };
