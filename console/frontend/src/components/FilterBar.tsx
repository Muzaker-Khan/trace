import { useEffect, useState, type ReactNode } from "react";

import { useDebounced } from "../lib/hooks";
import { label as humanize } from "../lib/format";
import { Icon } from "./Icon";

/** A search box that reports the text once typing pauses. */
export function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  const [text, setText] = useState(value);
  const settled = useDebounced(text, 300);
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (settled !== value) onChange(settled);
    // Only when the debounced text changes; `value` follows from it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settled]);

  return (
    <div className="search">
      <Icon name="search" size={15} />
      <input type="search" value={text} maxLength={100} placeholder={placeholder} aria-label={placeholder} onChange={(e) => setText(e.target.value)} />
      {text && (
        <button type="button" className="search-clear" aria-label="Clear search" onClick={() => setText("")}>
          <Icon name="close" size={13} />
        </button>
      )}
    </div>
  );
}

/** Toggle chips for a multi-choice filter. None selected means "all". */
export function ChipFilter({ label, options, selected, onChange, render }: {
  label: string;
  options: readonly string[];
  selected: string[];
  onChange: (next: string[]) => void;
  render?: (option: string) => ReactNode;
}) {
  return (
    <div className="chips" role="group" aria-label={label}>
      <span className="chips-label">{label}</span>
      {options.map((o) => {
        const on = selected.includes(o);
        return (
          <button key={o} type="button" className={`chip${on ? " on" : ""}`} aria-pressed={on} onClick={() => onChange(on ? selected.filter((s) => s !== o) : [...selected, o])}>
            {render ? render(o) : humanize(o)}
          </button>
        );
      })}
    </div>
  );
}

export function FilterBar({ children, onClear, active }: { children: ReactNode; onClear?: () => void; active?: boolean }) {
  return (
    <div className="filterbar">
      {children}
      {active && onClear && (
        <button type="button" className="link" onClick={onClear}>
          Clear filters
        </button>
      )}
    </div>
  );
}
