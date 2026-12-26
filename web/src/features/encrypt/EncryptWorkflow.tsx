import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  encryptFile,
  type DownloadResult,
  type EncryptFileOperation,
  type Health,
  type InspectKeyOperation
} from "../../api";
import { isAbortError, safeOperationError } from "../../api/errors";
import { ActionButton } from "../../components/ActionButton";
import { FilePicker } from "../../components/FilePicker";
import { Notice } from "../../components/Notice";
import { RecipientFields } from "../../components/RecipientFields";
import { TechnicalDetails } from "../../components/TechnicalDetails";
import { WorkflowLayout } from "../../components/WorkflowLayout";
import { useRecipients } from "../../hooks/useRecipients";
import { downloadBlob } from "../../lib/download";
import { suggestedEncryptedName } from "../../lib/filenames";
import { formatBytes } from "../../lib/format";
import { deriveWorkflowPhase } from "../../lib/workflow";

export type EncryptWorkflowProps = {
  health: Health;
  inspect?: InspectKeyOperation;
  encrypt?: EncryptFileOperation;
  save?: (result: DownloadResult) => void;
};

function limitMessage(label: string, maxBytes: number): string {
  return `${label} exceeds the ${maxBytes.toLocaleString()} byte limit.`;
}

export function EncryptWorkflow({
  health,
  inspect,
  encrypt = encryptFile,
  save = downloadBlob
}: EncryptWorkflowProps) {
  const [file, setFile] = useState<File | null>(null);
  const [outputFilename, setOutputFilename] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [completedFilename, setCompletedFilename] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mountedRef = useRef(true);
  const requestIdRef = useRef(0);
  const inFlightRef = useRef(false);
  const abortControllerRef = useRef<AbortController | null>(null);
  const capability = health.capabilities.encrypt;
  const recipients = useRecipients(health, inspect, clearOutcome);
  const fileError = file && file.size > health.maxFileBytes ? limitMessage("This file", health.maxFileBytes) : null;
  const readinessReason = !file ? "Choose a file to encrypt."
    : recipients.rows.some(row => !row.file) ? "Choose a public key for each recipient."
    : !outputFilename.trim() ? "Enter an output filename." : null;
  const canEncrypt = capability.available && Boolean(recipients.keys) && !fileError && !readinessReason && !busy;
  const phase = deriveWorkflowPhase({
    ready: Boolean(canEncrypt),
    complete: Boolean(completedFilename)
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
      inFlightRef.current = false;
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, []);

  function clearOutcome() {
    requestIdRef.current += 1;
    setError(null);
    setCompletedFilename(null);
  }

  function selectFile(nextFile: File | null) {
    if (busy) return;
    setFile(nextFile);
    setOutputFilename(suggestedEncryptedName(nextFile));
    clearOutcome();
  }

  function updateOutputFilename(value: string) {
    if (busy) return;
    setOutputFilename(value);
    clearOutcome();
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const { keys, expected } = recipients;
    if (!canEncrypt || !file || !keys || inFlightRef.current) return;

    const requestId = requestIdRef.current + 1;
    const controller = new AbortController();
    requestIdRef.current = requestId;
    inFlightRef.current = true;
    abortControllerRef.current = controller;
    setBusy(true);
    setError(null);
    setCompletedFilename(null);

    try {
      const result = expected
        ? await encrypt(file, keys, outputFilename.trim(), controller.signal, expected)
        : await encrypt(file, keys, outputFilename.trim(), controller.signal);
      if (!mountedRef.current || requestId !== requestIdRef.current) return;
      try {
        save(result);
      } catch {
        setError("The file was encrypted, but the download could not start. Try encrypting it again.");
        return;
      }
      setCompletedFilename(result.filename);
    } catch (caught: unknown) {
      if (!mountedRef.current || requestId !== requestIdRef.current) return;
      if (controller.signal.aborted || isAbortError(caught)) return;
      setError(safeOperationError(caught, "Could not encrypt this file. Confirm the recipient key and try again."));
    } finally {
      if (requestId === requestIdRef.current) inFlightRef.current = false;
      if (abortControllerRef.current === controller) abortControllerRef.current = null;
      if (mountedRef.current && requestId === requestIdRef.current) setBusy(false);
    }
  }

  return (
    <WorkflowLayout
      busy={busy || recipients.inspecting}
      capability={capability}
      description="Protect a file using the public key of each recipient."
      phase={phase}
      title="Encrypt a file"
    >
      {capability.available && (
        <form className="encryption-form" onSubmit={submit}>
          <FilePicker
            disabled={busy}
            error={fileError ?? undefined}
            file={file}
            hint={`File to protect, up to ${formatBytes(health.maxFileBytes)}`}
            id="encrypt-file"
            label="File to encrypt"
            onFile={selectFile}
          />
          <RecipientFields id="encrypt" recipients={recipients} disabled={busy} maxPemBytes={health.maxPemBytes} />
          <section aria-label="Encryption review" className="workflow-review">
            <h2>Review</h2>
            <dl className="review-list">
              <div>
                <dt>File</dt>
                <dd>{file ? file.name : "Not selected"}</dd>
              </div>
              <div>
                <dt>Size</dt>
                <dd>{file ? formatBytes(file.size) : "Not selected"}</dd>
              </div>
              {recipients.keys && <div>
                <dt>Recipients</dt>
                <dd>{recipients.rows.map(row => row.file?.name).join(", ")}</dd>
              </div>}
            </dl>
            <div className="output-filename-field">
              <label htmlFor="encrypt-output-filename">Output filename</label>
              <input
                id="encrypt-output-filename"
                disabled={busy}
                onChange={(event) => updateOutputFilename(event.target.value)}
                type="text"
                value={outputFilename}
              />
            </div>
            {readinessReason && !busy && !fileError && (
              <p className="workflow-readiness-reason" role="status">{readinessReason}</p>
            )}
          </section>

          <ActionButton busy={busy} busyLabel="Encrypting locally" disabled={!canEncrypt} type="submit">
            Encrypt file
          </ActionButton>
        </form>
      )}

      {error && <Notice kind="error" title="Encryption failed">{error}</Notice>}
      {completedFilename && (
        <Notice kind="success" title="File encrypted">
          Saved {completedFilename}.
        </Notice>
      )}

      <TechnicalDetails>
        <dl className="metadata-list">
          <div>
            <dt>Hybrid suite</dt>
            <dd>{health.kem}</dd>
          </div>
          <div>
            <dt>DEM</dt>
            <dd>{health.dem}</dd>
          </div>
          <div>
            <dt>New file format version</dt>
            <dd>{recipients.multiple ? health.multiRecipientFormatVersion : health.formatVersion}</dd>
          </div>
        </dl>
      </TechnicalDetails>
    </WorkflowLayout>
  );
}
