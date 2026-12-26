import type { ChangeEvent, DragEvent } from "react";
import { formatBytes } from "../lib/format";
import { Icon } from "./Icon";
import styles from "./FilePicker.module.css";

type CommonProps = {
  id: string;
  label: string;
  hint: string;
  accept?: string;
  error?: string;
  disabled?: boolean;
};

export type FilePickerProps = CommonProps & (
  | { kind?: "key" | "file" | "large"; file: File | null; onFile: (file: File | null) => void; onFiles?: never }
  | { kind?: "key"; file: File | null; onFiles: (files: File[]) => void; multiple: boolean }
  | { kind: "batch"; files: File[]; onFiles: (files: File[]) => void; feedbackId: string }
);

function FileSummary(props: FilePickerProps) {
  const { kind = "key", label, hint, id } = props;
  if (props.kind === "batch") {
    const count = props.files.length;
    const total = props.files.reduce((sum, file) => sum + file.size, 0);
    return <>
      <span className={styles.overline}><Icon name="batch" />{count ? "Selected files" : label}</span>
      <strong className={styles.title} id={`${id}-selection`} aria-live="polite">
        {count ? `${count} ${count === 1 ? "file" : "files"} · ${formatBytes(total)}` : "Drop files here"}
      </strong>
      <span className={styles.hint} id={`${props.feedbackId}-limits`}>{hint}</span>
      <span className={styles.action}><Icon name="folder" />{count ? "Add files" : "Choose files"}</span>
    </>;
  }
  const { file } = props;
  if (kind === "key") {
    return <>
      <span className={styles.glyph}><Icon name="keys" /></span>
      <span className={styles.copy}>
        <strong>{label}</strong>
        <span className={styles.hint} id={`${id}-description`} aria-live="polite">
          {file && <span className={styles.selection}>{file.name} · {formatBytes(file.size)}</span>}
          {hint}
        </span>
      </span>
      <Icon name={file ? "swap" : "folder"} />
    </>;
  }
  return <>
    <span className={styles.overline}><Icon name={kind} />{file ? "Selected file" : label}</span>
    <strong className={styles.title} id={`${id}-selection`} aria-live="polite">
      <bdi>{file?.name ?? "Drop a file here"}</bdi>
    </strong>
    <span className={styles.hint} id={`${id}-description`}>{file && `${formatBytes(file.size)} · `}{hint}</span>
    <span className={styles.action}><Icon name="folder" />{file ? "Change file" : "Choose file"}</span>
  </>;
}

export function FilePicker(props: FilePickerProps) {
  const { id, label, accept, error, disabled = false, onFiles } = props;
  const multiple = props.kind === "batch" || (props.onFiles && props.multiple);
  const descriptionId = props.kind === "batch" ? `${props.feedbackId}-limits` : `${id}-description`;
  const errorId = `${props.kind === "batch" ? props.feedbackId : id}-error`;
  const compact = !props.kind || props.kind === "key";
  const descriptions = [!compact && `${id}-selection`, descriptionId, error && errorId].filter(Boolean).join(" ");

  function selectFile(event: ChangeEvent<HTMLInputElement>) {
    if (disabled) return;
    const selection = Array.from(event.currentTarget.files ?? []);
    // Selection lives in the parent, so allow choosing this file again after a drop.
    event.currentTarget.value = "";
    if (onFiles) onFiles(selection);
    else props.onFile(selection[0] ?? null);
  }

  function dropFile(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    if (disabled) return;
    if (onFiles) onFiles(Array.from(event.dataTransfer.files));
    else props.onFile(event.dataTransfer.files.item(0));
  }

  return (
    <div className={styles.field}>
      <label
        className={compact ? styles.key : styles.hero}
        htmlFor={id}
        onDragOver={event => event.preventDefault()}
        onDrop={dropFile}
      >
        <FileSummary {...props} />
        <input
          accept={accept}
          aria-label={label}
          aria-describedby={descriptions}
          aria-invalid={error ? true : undefined}
          className={styles.input}
          disabled={disabled}
          id={id}
          multiple={multiple}
          onChange={selectFile}
          type="file"
        />
      </label>
      {error && <p className="field-error" id={errorId} role="alert">{error}</p>}
    </div>
  );
}
