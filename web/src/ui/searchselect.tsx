// A dropdown with a search box for long option lists. It replaces the native
// <select> where the list comes from data (applications, issuers,
// certificates, audit actions). The search matches the label, the detail,
// the value, and the group. The popover uses fixed positioning, so a card
// with overflow: hidden does not cut it.
import { Check, ChevronDown, Search } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { useOutside } from "./overlay";

export type SearchOption = { value: string; label: string; detail?: string; group?: string };

type Placement = { top?: number; bottom?: number; left: number; width: number; maxHeight: number };

export function SearchSelect(props: {
  label: string;
  value: string;
  options: SearchOption[];
  onChange: (value: string) => void;
  // A first option that clears the value. Filters use "Any".
  anyLabel?: string;
  placeholder?: string;
  variant?: "filter" | "field";
  id?: string;
  disabled?: boolean;
  // The search box shows when the list has more options than this.
  searchThreshold?: number;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [place, setPlace] = useState<Placement | undefined>(undefined);
  const wrap = useRef<HTMLDivElement | null>(null);
  const button = useRef<HTMLButtonElement | null>(null);
  const input = useRef<HTMLInputElement | null>(null);
  const list = useRef<HTMLDivElement | null>(null);
  const listID = useId();
  const variant = props.variant || "filter";
  const searchable = props.options.length > (props.searchThreshold ?? 6);
  const selected = props.options.find((option) => option.value === props.value);
  const shown = selected ? selected.label : props.value ? props.value : props.anyLabel || props.placeholder || "Select";
  const text = variant === "filter" ? `${props.label}: ${shown}` : shown;
  const q = query.trim().toLowerCase();
  const matches = props.options.filter((option) => !q || `${option.label} ${option.detail || ""} ${option.value} ${option.group || ""}`.toLowerCase().includes(q));
  const items: SearchOption[] = [...(props.anyLabel !== undefined && !q ? [{ value: "", label: props.anyLabel }] : []), ...matches];

  const close = (focusButton = false) => {
    setOpen(false);
    setQuery("");
    if (focusButton) button.current?.focus();
  };
  useOutside(wrap, () => close(), open);

  const place_ = () => {
    const rect = button.current?.getBoundingClientRect();
    if (!rect) return;
    // Options with a detail (an API name) need more room.
    const minWidth = props.options.some((option) => option.detail) ? 400 : 280;
    const width = Math.min(Math.max(rect.width, minWidth), window.innerWidth - 16);
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
    const below = window.innerHeight - rect.bottom - 12;
    const above = rect.top - 12;
    if (below >= 240 || below >= above) setPlace({ top: rect.bottom + 6, left, width, maxHeight: Math.max(160, Math.min(380, below)) });
    else setPlace({ bottom: window.innerHeight - rect.top + 6, left, width, maxHeight: Math.max(160, Math.min(380, above)) });
  };

  useEffect(() => {
    if (!open) return;
    place_();
    const index = items.findIndex((item) => item.value === props.value);
    setActive(index >= 0 ? index : 0);
    const onMove = (event: Event) => {
      // Scrolling inside the list does not move the button.
      if (list.current && event.target instanceof Node && list.current.contains(event.target)) return;
      place_();
    };
    window.addEventListener("resize", onMove);
    window.addEventListener("scroll", onMove, true);
    window.setTimeout(() => (searchable ? input.current : list.current)?.focus(), 0);
    return () => {
      window.removeEventListener("resize", onMove);
      window.removeEventListener("scroll", onMove, true);
    };
  }, [open]);

  useEffect(() => setActive(0), [q]);

  useEffect(() => {
    if (!open) return;
    list.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active, open]);

  const choose = (item?: SearchOption) => {
    if (!item) return;
    props.onChange(item.value);
    close(true);
  };
  const onKey = (event: KeyboardEvent) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => Math.min(items.length - 1, index + 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(0, index - 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(items[active]);
    } else if (event.key === "Escape") {
      // Close only the dropdown, not a dialog around it.
      event.preventDefault();
      event.stopPropagation();
      close(true);
    } else if (event.key === "Tab") {
      close();
    }
  };

  let lastGroup = "";
  return (
    <div className={`search-select ${variant}`} ref={wrap}>
      <button
        ref={button}
        id={props.id}
        type="button"
        className={variant === "filter" ? `filter-select search-trigger-button${props.value ? " set" : ""}` : "select search-trigger-button"}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={`${props.label}: ${shown}`}
        title={text}
        disabled={props.disabled}
        onClick={() => (open ? close() : setOpen(true))}
        onKeyDown={(event: KeyboardEvent) => {
          if (!open && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
            event.preventDefault();
            setOpen(true);
          }
        }}
      >
        <span className={`search-select-text${!selected && !props.value && variant === "field" ? " placeholder" : ""}`}>{text}</span>
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      {open && place ? (
        <div
          className="search-popover"
          style={{ top: place.top, bottom: place.bottom, left: place.left, width: place.width, maxHeight: place.maxHeight }}
          onMouseDown={(event: MouseEvent) => event.stopPropagation()}
        >
          {searchable ? (
            <div className="search-popover-input">
              <Search size={14} aria-hidden="true" />
              <input
                ref={input}
                type="search"
                role="searchbox"
                aria-label={`Search ${props.label.toLowerCase()}`}
                aria-controls={listID}
                aria-activedescendant={items[active] ? `${listID}-${active}` : undefined}
                placeholder={`Search ${props.label.toLowerCase()}`}
                value={query}
                autoComplete="off"
                onChange={(event: any) => setQuery(event.target.value)}
                onKeyDown={onKey}
              />
            </div>
          ) : null}
          <div
            ref={list}
            id={listID}
            className="search-popover-list"
            role="listbox"
            aria-label={props.label}
            tabIndex={searchable ? -1 : 0}
            onKeyDown={searchable ? undefined : onKey}
          >
            {items.map((item, index) => {
              const head = item.group && item.group !== lastGroup ? <div className="search-popover-group" role="presentation">{item.group}</div> : null;
              if (item.group) lastGroup = item.group;
              const isSelected = item.value === props.value;
              return (
                <div key={`${item.group || ""}-${item.value}`}>
                  {head}
                  <div
                    id={`${listID}-${index}`}
                    data-index={index}
                    role="option"
                    aria-selected={isSelected}
                    className={`search-option${index === active ? " active" : ""}${isSelected ? " selected" : ""}`}
                    onMouseEnter={() => setActive(index)}
                    onClick={() => choose(item)}
                  >
                    <span className="search-option-check" aria-hidden="true">{isSelected ? <Check size={13} /> : null}</span>
                    <span className="search-option-label">{item.label}</span>
                    {item.detail ? <span className="search-option-detail">{item.detail}</span> : null}
                  </div>
                </div>
              );
            })}
            {!items.length ? <div className="search-popover-empty">No match for "{query}"</div> : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
