// Menus, dialogs, and notifications.
import { AlertCircle, CheckCircle2, Info, MoreHorizontal, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

export function useOutside(ref: { current: HTMLElement | null }, onOutside: () => void, active: boolean) {
  useEffect(() => {
    if (!active) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onOutside();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onOutside();
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [active]);
}

export type MenuEntry = {
  label: string;
  hint?: string;
  icon?: any;
  danger?: boolean;
  disabled?: boolean;
  onSelect: () => void;
} | "separator" | null | false;

// An overflow menu ("More actions"). Disabled entries show their hint, so the
// user can see why an action is not available.
export function Menu(props: { entries: MenuEntry[]; label?: string; small?: boolean; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement | null>(null);
  useOutside(ref, () => setOpen(false), open);
  const entries = props.entries.filter(Boolean) as Exclude<MenuEntry, null | false>[];
  const name = props.label || "More actions";
  return (
    <div className="menu-wrap" ref={ref}>
      <button
        type="button"
        className={props.small ? "btn sm icon ghost" : "btn icon"}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={name}
        title={name}
        disabled={props.disabled}
        onClick={(e: MouseEvent) => {
          e.stopPropagation();
          setOpen(!open);
        }}
      >
        <MoreHorizontal size={16} aria-hidden="true" />
      </button>
      {open ? (
        <div className="menu" role="menu" onClick={(e: MouseEvent) => e.stopPropagation()}>
          {entries.map((entry, i) => entry === "separator" ? <div key={`sep-${i}`} className="menu-sep" role="separator" /> : (
            <button
              key={entry.label}
              type="button"
              role="menuitem"
              className={`menu-item${entry.danger ? " danger" : ""}`}
              disabled={entry.disabled}
              onClick={() => {
                setOpen(false);
                entry.onSelect();
              }}
            >
              {entry.icon ? <entry.icon size={15} aria-hidden="true" /> : <span className="menu-icon-space" />}
              <span>
                {entry.label}
                {entry.hint ? <small>{entry.hint}</small> : null}
              </span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}

// A modal dialog. busy blocks Escape and the backdrop while a request runs.
export function Modal(props: {
  title: string;
  description?: unknown;
  icon?: unknown;
  tone?: "danger" | "default";
  busy?: boolean;
  size?: "sm" | "md" | "lg";
  onClose: () => void;
  footer?: unknown;
  as?: "form";
  onSubmit?: (e: Event) => void;
  children?: unknown;
}) {
  const titleID = useRef(`dialog-${Math.random().toString(36).slice(2)}`).current;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !props.busy) props.onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [props.onClose, props.busy]);
  const Tag = props.as === "form" ? "form" : "section";
  return (
    <div className="overlay" role="presentation" onMouseDown={(e: MouseEvent) => { if (e.target === e.currentTarget && !props.busy) props.onClose(); }}>
      <Tag
        className={`modal ${props.size || "md"}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleID}
        onSubmit={props.onSubmit}
      >
        <div className="modal-head">
          {props.icon ? <div className={`modal-icon${props.tone === "danger" ? " danger" : ""}`}>{props.icon}</div> : null}
          <div className="modal-title">
            <h2 id={titleID}>{props.title}</h2>
            {props.description ? <div className="modal-desc">{props.description}</div> : null}
          </div>
          <button type="button" className="btn icon ghost" disabled={props.busy} onClick={props.onClose} aria-label={`Close: ${props.title}`}>
            <X size={16} aria-hidden="true" />
          </button>
        </div>
        {props.children ? <div className="modal-body">{props.children}</div> : null}
        {props.footer ? <div className="modal-foot">{props.footer}</div> : null}
      </Tag>
    </div>
  );
}

export type ToastNotice = {
  id: number;
  message: string;
  tone: "ok" | "error" | "info";
  closing: boolean;
};

// An error text from errorText() is "code: message request_id=...". The
// toast shows the message first and the code and request ID below it.
function splitNotice(message: string) {
  const match = message.match(/^([a-z0-9_]+): ([\s\S]*?)(?: request_id=(\S+))?$/);
  if (!match) return { title: message, detail: "" };
  const detail = [match[1], match[3] ? `request ${match[3]}` : ""].filter(Boolean).join(" · ");
  return { title: match[2] || match[1], detail };
}

export function ToastStack(props: { notices: ToastNotice[]; onDismiss: (id: number) => void }) {
  return (
    <div className="toasts" role="status" aria-live="polite" aria-atomic="false">
      {props.notices.map((notice) => {
        const Icon = notice.tone === "ok" ? CheckCircle2 : notice.tone === "error" ? AlertCircle : Info;
        const text = notice.tone === "error" ? splitNotice(notice.message) : { title: notice.message, detail: "" };
        return (
          <div key={notice.id} className={`toast ${notice.tone}${notice.closing ? " closing" : ""}`}>
            <Icon size={18} aria-hidden="true" />
            <div className="toast-text">
              <strong>{text.title}</strong>
              {text.detail ? <p>{text.detail}</p> : null}
            </div>
            <button type="button" className="copy-btn" onClick={() => props.onDismiss(notice.id)} aria-label="Dismiss notification" title="Dismiss notification">
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
