import { useEffect, useLayoutEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from "react";
import {
  encryptFile,
  type DownloadResult,
  type EncryptFileOperation,
  type Health,
  type InspectKeyOperation
} from "../../api";
import { ActionButton } from "../../components/ActionButton";
import { Notice } from "../../components/Notice";
import { RecipientFields } from "../../components/RecipientFields";
import { WorkflowLayout } from "../../components/WorkflowLayout";
import { useRecipients } from "../../hooks/useRecipients";
import { downloadBlob } from "../../lib/download";
import { formatBytes } from "../../lib/format";
import { deriveWorkflowPhase } from "../../lib/workflow";
import { MAX_BATCH_FILES, useBatchEncryption, validateBatchFiles } from "./useBatchEncryption";

export type BatchEncryptWorkflowProps = {
  health: Health;
  inspect?: InspectKeyOperation;
  encrypt?: EncryptFileOperation;
  save?: (result: DownloadResult) => void;
  onPendingResultsChange?: (pending: boolean) => void;
};

const ITEM_STATUS_LABELS = {
  queued: "Queued",
  encrypting: "Encrypting",
  complete: "Encrypted — ready to download",
  failed: "Failed",
  cancelled: "Cancelled"
};

export function BatchEncryptWorkflow({
  health,
  inspect,
  encrypt = encryptFile,
  save = downloadBlob,
  onPendingResultsChange
}: BatchEncryptWorkflowProps) {
  const [files, setFiles] = useState<File[]>([]);
  const [selectionError, setSelectionError] = useState<string | null>(null);
  const [downloaded, setDownloaded] = useState<Set<number>>(() => new Set());
  const [downloadErrors, setDownloadErrors] = useState<Record<number, string>>({});
  const [cancelling, setCancelling] = useState(false);
  const { items, busy, start, cancel, clear } = useBatchEncryption(encrypt);
  const capability = health.capabilities.encrypt;
  const locked = busy || items.length > 0;
  const recipients = useRecipients(health, inspect);
  const readinessReason = validateBatchFiles(files, health.maxFileBytes) ??
    (recipients.rows.some(row => !row.file) ? "Choose a public key for each recipient." : null);
  const canStart = capability.available && !locked && !readinessReason && Boolean(recipients.keys);
  const completeCount = items.filter((item) => item.status === "complete").length;
  const failedCount = items.filter((item) => item.status === "failed").length;
  const cancelledCount = items.filter((item) => item.status === "cancelled").length;
  const processedCount = completeCount + failedCount + cancelledCount;
  const pendingResults = items.some((item) => item.result && !downloaded.has(item.id));
  const pendingCallbackRef = useRef(onPendingResultsChange);

  useEffect(() => {
    pendingCallbackRef.current = onPendingResultsChange;
  }, [onPendingResultsChange]);

  useLayoutEffect(() => {
    pendingCallbackRef.current?.(pendingResults);
  }, [pendingResults]);

  useEffect(() => () => pendingCallbackRef.current?.(false), []);

  function addFiles(nextFiles: File[]) {
    if (locked || nextFiles.length === 0) return;
    const nextSelection = [...files, ...nextFiles];
    const error = validateBatchFiles(nextSelection, health.maxFileBytes);
    if (error) {
      setSelectionError(`Files were not added. ${error}`);
      return;
    }
    setFiles(nextSelection);
    setSelectionError(null);
  }

  function selectFiles(event: ChangeEvent<HTMLInputElement>) {
    const selectedFiles = Array.from(event.currentTarget.files ?? []);
    event.currentTarget.value = "";
    addFiles(selectedFiles);
  }

  function dropFiles(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    addFiles(Array.from(event.dataTransfer.files));
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canStart || !recipients.keys) return;
    setSelectionError(null);
    setCancelling(false);
    start(files, recipients.keys, recipients.expected);
  }

  function clearBatch() {
    if (busy) return;
    clear();
    setFiles([]);
    recipients.reset();
    setDownloaded(new Set());
    setDownloadErrors({});
    setSelectionError(null);
    setCancelling(false);
  }

  function download(id: number, result: DownloadResult) {
    try {
      save(result);
      setDownloaded((current) => new Set(current).add(id));
      setDownloadErrors((current) => {
        const next = { ...current };
        delete next[id];
        return next;
      });
    } catch {
      setDownloadErrors((current) => ({
        ...current,
        [id]: "The download could not start. Try downloading this file again."
      }));
    }
  }

  return (
    <WorkflowLayout
      busy={busy || recipients.inspecting}
      capability={capability}
      description="Encrypt every file for the same recipients, then download each protected file."
      phase={deriveWorkflowPhase({ ready: canStart || items.length > 0, complete: items.length > 0 && completeCount === items.length })}
      title="Encrypt multiple files"
    >
      {capability.available && (
        <form className="batch-encryption-form" onSubmit={submit}>
          <div className="file-picker-field">
            <label
              className={files.length ? "file-picker file-picker-selected" : "file-picker"}
              htmlFor="batch-encrypt-files"
              onDragOver={(event) => event.preventDefault()}
              onDrop={dropFiles}
            >
              <span className="file-picker-label">Files to encrypt</span>
              <span className="file-picker-prompt">Choose files or drop them here</span>
              <span className="file-picker-selection">
                {files.length ? `${files.length} files · ${formatBytes(files.reduce((total, file) => total + file.size, 0))}` : "No files selected"}
              </span>
              <input
                aria-label="Files to encrypt"
                aria-describedby={`batch-file-limits${selectionError ? " batch-file-error" : ""}`}
                aria-invalid={selectionError ? true : undefined}
                className="file-picker-input"
                disabled={locked}
                id="batch-encrypt-files"
                multiple
                onChange={selectFiles}
                type="file"
              />
            </label>
            <p className="field-hint" id="batch-file-limits">
              Up to {MAX_BATCH_FILES} files and {formatBytes(health.maxFileBytes)} total. Files are processed one at a time.
            </p>
            {selectionError && <p className="field-error" id="batch-file-error" role="alert">{selectionError}</p>}
          </div>

          {!items.length && files.length > 0 && (
            <ul aria-label="Selected files" className="batch-file-list">
              {files.map((file, index) => (
                <li key={index}>
                  <span className="batch-file-name">{file.name}<small>{formatBytes(file.size)}</small></span>
                  <button
                    aria-label={`Remove ${file.name}`}
                    disabled={locked}
                    onClick={() => {
                      if (locked) return;
                      setFiles((current) => current.filter((_, position) => position !== index));
                      setSelectionError(null);
                    }}
                    type="button"
                  >Remove</button>
                </li>
              ))}
            </ul>
          )}

          <RecipientFields id="batch-encrypt" recipients={recipients} disabled={locked} maxPemBytes={health.maxPemBytes} />
          {!locked && readinessReason && <p className="workflow-readiness-reason" role="status">{readinessReason}</p>}
          {!items.length && <ActionButton busyLabel="Encrypting batch" disabled={!canStart} type="submit">Encrypt batch</ActionButton>}
          {busy && (
            <button
              disabled={cancelling}
              onClick={() => { setCancelling(true); cancel(); }}
              type="button"
            >{cancelling ? "Cancelling batch" : "Cancel batch"}</button>
          )}
        </form>
      )}

      {items.length > 0 && (
        <section aria-label="Batch results" className="batch-results">
          <h2>{busy ? "Encrypting batch" : "Batch results"}</h2>
          <p aria-live="polite" role="status">
            {processedCount} of {items.length} files processed · {completeCount} encrypted · {failedCount} failed · {cancelledCount} cancelled
          </p>
          {cancelling && busy && <Notice kind="info">Cancellation requested. Completed files remain available to download.</Notice>}
          {completeCount > 0 && (
            <Notice kind="info">
              Download each encrypted file below. Results stay in this tab until you clear the batch or leave the page.
            </Notice>
          )}
          <ul aria-label="File encryption results" className="batch-file-list">
            {items.map((item) => (
              <li key={item.id}>
                <div className="batch-file-name">
                  <strong>{item.file.name}</strong>
                  <small>{item.result?.filename ?? item.outputFilename}</small>
                  <span>
                    {item.status === "complete" && downloaded.has(item.id) ? "Download started" : ITEM_STATUS_LABELS[item.status]}
                  </span>
                  {item.error && <p className="field-error" role="alert">{item.error}</p>}
                  {downloadErrors[item.id] && <p className="field-error" role="alert">{downloadErrors[item.id]}</p>}
                </div>
                {item.result && (
                  <button aria-label={`Download ${item.result.filename}`} onClick={() => download(item.id, item.result!)} type="button">
                    Download
                  </button>
                )}
              </li>
            ))}
          </ul>
          <button disabled={busy} onClick={clearBatch} type="button">Clear batch</button>
        </section>
      )}
    </WorkflowLayout>
  );
}
