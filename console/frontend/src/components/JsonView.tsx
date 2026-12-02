import { useState } from "react";

import { Icon } from "./Icon";
import { CopyButton } from "./ui";

/**
 * A collapsible tree for a raw event.
 *
 * Everything in it is rendered as text nodes. Event payloads contain strings
 * an attacker wrote (that is why they were flagged), so nothing here is ever
 * interpreted as markup, and long values are shown in full only on request.
 */
export function JsonView({ value, title = "Raw event" }: { value: unknown; title?: string }) {
  return (
    <div className="json">
      <div className="json-head">
        <span>{title}</span>
        <CopyButton text={JSON.stringify(value, null, 2)} label="Copy JSON" />
      </div>
      <div className="json-body">
        <Node value={value} depth={0} />
      </div>
    </div>
  );
}

function Node({ value, name, depth }: { value: unknown; name?: string; depth: number }) {
  const [open, setOpen] = useState(depth < 2);
  const key = name !== undefined ? <span className="json-key">{name}: </span> : null;

  if (value === null || typeof value !== "object") {
    return (
      <div className="json-line">
        {key}
        <Scalar value={value} />
      </div>
    );
  }

  const entries: Array<[string, unknown]> = Array.isArray(value) ? value.map((v, i) => [String(i), v]) : Object.entries(value as Record<string, unknown>);
  const brackets = Array.isArray(value) ? ["[", "]"] : ["{", "}"];
  if (entries.length === 0) {
    return (
      <div className="json-line">
        {key}
        <span className="json-punct">{brackets.join("")}</span>
      </div>
    );
  }

  return (
    <div className="json-node">
      <button type="button" className="json-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name={open ? "chevronDown" : "chevronRight"} size={12} />
        {key}
        <span className="json-punct">
          {brackets[0]}
          {!open && ` ${entries.length} ${entries.length === 1 ? "item" : "items"} ${brackets[1]}`}
        </span>
      </button>
      {open && (
        <div className="json-children">
          {entries.map(([k, v]) => (
            <Node key={k} name={Array.isArray(value) ? undefined : k} value={v} depth={depth + 1} />
          ))}
        </div>
      )}
      {open && <div className="json-punct json-close">{brackets[1]}</div>}
    </div>
  );
}

function Scalar({ value }: { value: unknown }) {
  const [full, setFull] = useState(false);
  if (typeof value === "string") {
    const long = value.length > 400;
    return (
      <span className="json-string">
        "{long && !full ? `${value.slice(0, 400)}…` : value}"
        {long && (
          <button type="button" className="link json-more" onClick={() => setFull(!full)}>
            {full ? "show less" : `show all ${value.length.toLocaleString()} characters`}
          </button>
        )}
      </span>
    );
  }
  if (typeof value === "number") return <span className="json-number">{String(value)}</span>;
  if (typeof value === "boolean") return <span className="json-bool">{String(value)}</span>;
  return <span className="json-null">null</span>;
}
