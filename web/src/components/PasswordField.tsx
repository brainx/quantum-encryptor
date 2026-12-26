import { createContext, useContext, useLayoutEffect, useRef, useState, type ComponentProps } from "react";

type SyncField = () => boolean;

function syncFields(fields: Set<SyncField>) {
  let changed = false;
  for (const sync of fields) {
    if (sync()) changed = true;
  }
  return changed;
}

const PasswordGroup = createContext<Set<SyncField> | null>(null);

// AutoFill can update several inputs but notify only one, or none. Read all
// values in the same event before React can restore stale controlled values.
export function PasswordForm({ onSubmit, ...props }: Pick<ComponentProps<"form">, "className" | "onSubmit" | "children">) {
  const [fields] = useState(() => new Set<SyncField>());
  return (
    <PasswordGroup.Provider value={fields}>
      <form
        {...props}
        onClickCapture={() => syncFields(fields)}
        onSubmit={(event) => {
          // A direct submit can skip click and blur. Revalidate changed values
          // before letting a subsequent submit use the updated password.
          if (syncFields(fields)) {
            event.preventDefault();
            return;
          }
          onSubmit?.(event);
        }}
      />
    </PasswordGroup.Provider>
  );
}

export type PasswordFieldProps = {
  id: string;
  label: string;
  value: string;
  autoComplete: "new-password" | "current-password";
  describedBy?: string;
  disabled?: boolean;
  onChange: (value: string) => void;
};

export function PasswordField({ id, label, value, autoComplete, describedBy, disabled = false, onChange }: PasswordFieldProps) {
  const [visibility, setVisibility] = useState<"hidden" | "visible" | "blocked">("hidden");
  const visible = visibility === "visible";
  const inputRef = useRef<HTMLInputElement>(null);
  const group = useContext(PasswordGroup);

  useLayoutEffect(() => {
    if (!value || disabled) setVisibility("hidden");
  }, [value, disabled]);

  useLayoutEffect(() => {
    // WebKit can keep an autofilled value masked even after the type changes.
    if (!visible || !inputRef.current) return;
    const mask = getComputedStyle(inputRef.current).getPropertyValue("-webkit-text-security");
    if (mask && mask !== "none") setVisibility("blocked");
  }, [visible]);

  function syncValue() {
    const input = inputRef.current;
    if (!input || disabled || input.value === value) return false;
    if (visibility === "blocked") setVisibility("hidden");
    onChange(input.value);
    return true;
  }

  useLayoutEffect(() => {
    if (!group) return;
    group.add(syncValue);
    return () => { group.delete(syncValue); };
  });

  function syncPasswords() {
    if (group) syncFields(group);
    else syncValue();
  }

  return (
    <div className="password-field">
      <label htmlFor={id}>{label}</label>
      <div className="password-field-control">
        <input
          ref={inputRef}
          aria-describedby={describedBy}
          autoCapitalize="none"
          autoComplete={autoComplete}
          autoCorrect="off"
          disabled={disabled}
          id={id}
          onBlur={syncPasswords}
          onChange={(event) => {
            if (event.nativeEvent.type === "change") syncPasswords();
          }}
          onInput={syncPasswords}
          spellCheck={false}
          type={visible ? "text" : "password"}
          value={value}
        />
        <button
          aria-label={visible ? "Hide password" : "Show password"}
          disabled={disabled}
          onClick={() => {
            if (!group) syncValue();
            setVisibility(visible ? "hidden" : "visible");
          }}
          type="button"
        >
          {visible ? "Hide" : "Show"}
        </button>
      </div>
      {visibility === "blocked" && (
        <p className="field-hint" role="status">
          Your browser is keeping this password hidden. View it in your password manager.
        </p>
      )}
    </div>
  );
}
