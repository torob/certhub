// Form fields. Each field has a visible label that names its control, help
// text, and an error text.
import QRCode from "qrcode";
import { Check, Plus, X } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { localDateTimeInputValue, rfc3339FromLocalInput } from "../lib/format";
import { listError, listItemError, normalizeListValues, splitList, type ListInputMode } from "../lib/validation";
import { SearchSelect, type SearchOption } from "./searchselect";

type FieldFrame = {
  label: string;
  help?: unknown;
  error?: string;
  optional?: boolean;
  className?: string;
};

function Frame(props: FieldFrame & { id: string; children?: unknown }) {
  return (
    <div className={`field${props.className ? ` ${props.className}` : ""}`}>
      <label htmlFor={props.id}>
        {props.label}
        {props.optional ? <span className="optional"> (optional)</span> : null}
      </label>
      {props.children}
      {props.error ? <span className="field-error" id={`${props.id}-error`}>{props.error}</span> : props.help ? <span className="help" id={`${props.id}-help`}>{props.help}</span> : null}
    </div>
  );
}

export function TextField(props: FieldFrame & {
  value: string;
  onChange: (value: string) => void;
  type?: string;
  placeholder?: string;
  mono?: boolean;
  autoComplete?: string;
  inputMode?: string;
  maxLength?: number;
  autoFocus?: boolean;
  disabled?: boolean;
  onBlur?: () => void;
}) {
  const id = useId();
  return (
    <Frame {...props} id={id}>
      <input
        id={id}
        className={`input${props.mono ? " mono" : ""}`}
        type={props.type || "text"}
        value={props.value}
        placeholder={props.placeholder}
        autoComplete={props.autoComplete || "off"}
        inputMode={props.inputMode}
        maxLength={props.maxLength}
        autoFocus={props.autoFocus}
        disabled={props.disabled}
        aria-invalid={props.error ? "true" : undefined}
        aria-describedby={props.error ? `${id}-error` : props.help ? `${id}-help` : undefined}
        onChange={(e: any) => props.onChange(e.target.value)}
        onBlur={props.onBlur}
      />
    </Frame>
  );
}

export function SelectField(props: FieldFrame & { value: string; options: string[][]; onChange: (value: string) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <Frame {...props} id={id}>
      <select
        id={id}
        className="select"
        value={props.value}
        disabled={props.disabled}
        aria-invalid={props.error ? "true" : undefined}
        onChange={(e: any) => props.onChange(e.target.value)}
      >
        {props.options.map(([value, text]) => <option key={value || "empty"} value={value}>{text}</option>)}
      </select>
    </Frame>
  );
}

// A form field with a searchable dropdown, for lists that come from data.
export function SearchSelectField(props: FieldFrame & { value: string; options: SearchOption[]; onChange: (value: string) => void; placeholder?: string; anyLabel?: string; disabled?: boolean }) {
  const id = useId();
  return (
    <Frame {...props} id={id}>
      <SearchSelect id={id} variant="field" label={props.label} value={props.value} options={props.options} onChange={props.onChange} placeholder={props.placeholder} anyLabel={props.anyLabel} disabled={props.disabled} searchThreshold={0} />
    </Frame>
  );
}

export function TextAreaField(props: FieldFrame & { value: string; onChange: (value: string) => void; placeholder?: string; rows?: number }) {
  const id = useId();
  return (
    <Frame {...props} id={id}>
      <textarea
        id={id}
        className="textarea"
        rows={props.rows || 3}
        value={props.value}
        placeholder={props.placeholder}
        autoComplete="off"
        onChange={(e: any) => props.onChange(e.target.value)}
      />
    </Frame>
  );
}

export function CheckboxField(props: { label: string; help?: unknown; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void }) {
  const id = useId();
  return (
    <div className="checkbox">
      <input id={id} type="checkbox" checked={props.checked} disabled={props.disabled} onChange={(e: any) => props.onChange(e.target.checked)} />
      <label htmlFor={id}>
        {props.label}
        {props.help ? <small>{props.help}</small> : null}
      </label>
    </div>
  );
}

export function DateTimeField(props: FieldFrame & { value: string; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <Frame {...props} id={id}>
      <input
        id={id}
        className="input"
        type="datetime-local"
        autoComplete="off"
        value={localDateTimeInputValue(props.value)}
        onChange={(e: any) => props.onChange(rfc3339FromLocalInput(e.target.value))}
      />
    </Frame>
  );
}

export type RadioOption = { value: string; title: string; text?: string; disabled?: boolean; mono?: boolean };

// A group of choice cards for a small set of options.
export function RadioCards(props: { label: string; value: string; options: RadioOption[]; help?: unknown; hideLabel?: boolean; onChange: (value: string) => void }) {
  return (
    <fieldset className="field radio-group">
      <legend className={props.hideLabel ? "sr-only" : undefined}>{props.label}</legend>
      <div className="radio-cards" role="radiogroup" aria-label={props.label}>
        {props.options.map((option) => (
          <button
            key={option.value || "empty"}
            type="button"
            role="radio"
            aria-checked={props.value === option.value}
            disabled={option.disabled}
            className={`radio-card${props.value === option.value ? " on" : ""}`}
            onClick={() => props.onChange(option.value)}
          >
            <strong className={option.mono ? "mono" : ""}>{option.title}</strong>
            {option.text ? <span>{option.text}</span> : null}
          </button>
        ))}
      </div>
      {props.help ? <span className="help">{props.help}</span> : null}
    </fieldset>
  );
}

export type CheckOption = { value: string; title: string; text?: string; badges?: unknown; mono?: boolean; disabled?: boolean };

// A group of cards where the user selects zero or more options. Each card is a
// checkbox for assistive technology.
export function CheckCards(props: { label: string; values: string[]; options: CheckOption[]; help?: unknown; hideLabel?: boolean; onChange: (values: string[]) => void }) {
  const toggle = (value: string) => {
    props.onChange(props.values.includes(value) ? props.values.filter((item) => item !== value) : [...props.values, value]);
  };
  return (
    <fieldset className="field radio-group">
      <legend className={props.hideLabel ? "sr-only" : undefined}>{props.label}</legend>
      <div className="radio-cards check-cards">
        {props.options.map((option) => {
          const on = props.values.includes(option.value);
          return (
            <button
              key={option.value}
              type="button"
              role="checkbox"
              aria-checked={on}
              disabled={option.disabled}
              className={`radio-card check-card${on ? " on" : ""}`}
              onClick={() => toggle(option.value)}
            >
              <span className="tick" aria-hidden="true">{on ? <Check size={12} strokeWidth={3} /> : null}</span>
              <strong className={option.mono ? "mono" : ""}>{option.title}</strong>
              {option.text ? <span>{option.text}</span> : null}
              {option.badges ? <span className="card-badges">{option.badges}</span> : null}
            </button>
          );
        })}
      </div>
      {props.help ? <span className="help">{props.help}</span> : null}
    </fieldset>
  );
}

// A list of domains or IP/CIDR values. The user types one value and presses
// Enter, or pastes a list separated by commas, semicolons, or new lines.
export function ListInput(props: {
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  mode: ListInputMode;
  placeholder: string;
  help?: unknown;
  chipState?: (value: string) => "ok" | "bad" | "";
  chipTitle?: (value: string) => string;
  hideLabel?: boolean;
}) {
  const id = useId();
  const [draft, setDraft] = useState("");
  const add = (raw: string) => {
    props.onChange(normalizeListValues([...props.values, ...splitList(raw)], props.mode));
    setDraft("");
  };
  const draftError = draft ? listItemError(draft, props.mode) : "";
  const valuesError = listError(props.values, props.label, props.mode);
  return (
    <div className="field list-input">
      <label htmlFor={id} className={props.hideLabel ? "sr-only" : undefined}>{props.label}</label>
      <div className="input-row">
        <input
          id={id}
          className="input mono"
          value={draft}
          placeholder={props.placeholder}
          autoComplete="off"
          aria-invalid={draftError ? "true" : undefined}
          onChange={(e: any) => {
            const value = e.target.value;
            if (/[,;\n]/.test(value)) add(value);
            else setDraft(value);
          }}
          onBlur={() => (draft.trim() && !draftError ? add(draft) : undefined)}
          onKeyDown={(e: any) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              if (draft.trim() && !draftError) add(draft);
            }
          }}
          onPaste={(e: any) => {
            const text = e.clipboardData?.getData("text") || "";
            if (/[,;\n]/.test(text)) {
              e.preventDefault();
              add(text);
            }
          }}
        />
        <button type="button" className="btn" disabled={!draft.trim() || Boolean(draftError)} onClick={() => add(draft)}>
          <Plus size={14} aria-hidden="true" />Add
        </button>
      </div>
      {props.values.length ? (
        <div className="chips">
          {props.values.map((value) => {
            const state = props.chipState?.(value) || "";
            return (
              <span key={value} className={`chip${state ? ` ${state}` : ""}`} title={props.chipTitle?.(value)}>
                {value}
                <button type="button" aria-label={`Remove ${value}`} title={`Remove ${value}`} onClick={() => props.onChange(props.values.filter((item) => item !== value))}>
                  <X size={12} aria-hidden="true" />
                </button>
              </span>
            );
          })}
        </div>
      ) : null}
      {draftError ? <span className="field-error">{draftError}</span> : valuesError ? <span className="field-error">{valuesError}</span> : props.help ? <span className="help">{props.help}</span> : null}
    </div>
  );
}

export function QRCodeImage(props: { value: string }) {
  const [canvas, setCanvas] = useState<HTMLCanvasElement | null>(null);
  useEffect(() => {
    let canceled = false;
    if (!canvas) return () => {
      canceled = true;
    };
    QRCode.toCanvas(canvas, props.value, { margin: 1, width: 192, errorCorrectionLevel: "M" })
      .catch(() => {
        if (!canceled) {
          const ctx = canvas.getContext("2d");
          ctx?.clearRect(0, 0, canvas.width, canvas.height);
        }
      });
    return () => {
      canceled = true;
    };
  }, [props.value, canvas]);
  return <canvas ref={setCanvas} className="qr-code" width={192} height={192} role="img" aria-label="Authenticator QR code" />;
}

// A form section with a title and a short description.
export function FormSection(props: { title: string; description?: unknown; children?: unknown }) {
  return (
    <div className="form-section">
      <h3>{props.title}</h3>
      {props.description ? <p className="form-desc">{props.description}</p> : null}
      <div className="form-fields">{props.children}</div>
    </div>
  );
}
