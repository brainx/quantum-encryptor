import { useLayoutEffect, useRef } from "react";
import type { useRecipients } from "../hooks/useRecipients";
import { formatBytes } from "../lib/format";
import { FilePicker } from "./FilePicker";
import { RecipientFingerprintField } from "./RecipientFingerprintField";

type Props = {
  id: string;
  recipients: ReturnType<typeof useRecipients>;
  disabled: boolean;
  maxPemBytes: number;
};

export function RecipientFields({ id, recipients, disabled, maxPemBytes }: Props) {
  const { rows, multiple, limit } = recipients;
  const focusIndex = useRef<number | null>(null);
  const hintId = multiple ? `${id}-fingerprint-hint` : undefined;
  const remaining = limit - rows.length + 1;
  const hint = multiple ? "Choose a public PEM key for this recipient."
    : limit > 1 ? `Select up to ${limit} public PEM keys, ${formatBytes(maxPemBytes)} total.`
    : `Recipient public PEM key, up to ${formatBytes(maxPemBytes)}`;

  useLayoutEffect(() => {
    const index = focusIndex.current;
    if (index === null) return;
    focusIndex.current = null;
    document.getElementById(`${id}-public-key${index ? `-${index + 1}` : ""}`)?.focus();
  }, [id, rows.length]);

  return (
    <div className={multiple ? "recipient-fields recipient-group" : "recipient-fields"}>
      {multiple && <div className="recipient-summary">
        <p role="status"><strong>{rows.length} recipients</strong> · Each can open the entire file independently. Include your own key if you need access.</p>
        <p className="field-hint" id={hintId}>Compare each fingerprint over a separate trusted channel. Paste an expected fingerprint below to check for a match. A match alone does not verify identity.</p>
      </div>}
      {rows.map((row, index) => {
        const number = index + 1;
        const suffix = index ? `-${number}` : "";
        const label = index ? `Recipient ${number} public key` : "Recipient public key";
        return (
          <div className="recipient-row" key={row.id} role="group" aria-label={`Recipient ${number}`}>
            {multiple && <div className="recipient-actions">
              <strong>Recipient {number}</strong>
              <button type="button" disabled={disabled} aria-label={`Remove recipient ${number}`}
                onClick={() => {
                  focusIndex.current = Math.min(index, rows.length - 2);
                  recipients.remove(row.id);
                }}>Remove</button>
            </div>}
            <FilePicker id={`${id}-public-key${suffix}`} label={label}
              multiple={remaining > 1} onFiles={files => recipients.select(row.id, files)}
              accept=".pem,application/x-pem-file" file={row.file} disabled={disabled} hint={hint} />
            {row.loading && <p className="workflow-readiness-reason" role="status">Inspecting recipient key.</p>}
            {row.error && <div className="field-error" role="alert">
              {row.inspection && !row.fingerprint && <strong>Choose a supported public key</strong>}
              {row.inspection?.keyInfo?.key_type === "private" && <p>Private key — not valid for encryption</p>}
              <p>{row.error}</p>
            </div>}
            {row.fingerprint && !row.error && <>
              <dl className="review-list">
                <div><dt>Recipient key</dt><dd>Compatible public key</dd></div>
                <div><dt>Recipient public-key fingerprint</dt><dd className="fingerprint">{row.fingerprint}</dd></div>
              </dl>
              {!multiple && <p className="field-hint">Compare this complete fingerprint with the recipient over a separate trusted channel before encrypting.</p>}
            </>}
            <RecipientFingerprintField id={`${id}-expected-fingerprint${suffix}`} sharedHintId={hintId}
              recipientNumber={index ? number : undefined} value={row.expected} actual={row.fingerprint}
              supported={recipients.supportsFingerprint} disabled={disabled}
              onChange={value => recipients.setExpected(row.id, value)} />
          </div>
        );
      })}
      {rows.length > limit && <p role="alert">The recipient limit is {limit}. Remove extra recipients or restart an updated service.</p>}
      {recipients.exceedsBudget && <p className="field-error" role="alert">
        The combined recipient keys exceed the {formatBytes(maxPemBytes)} limit.
      </p>}
      {rows.length < limit && <button className="add-recipient" type="button" disabled={disabled}
        onClick={() => { focusIndex.current = rows.length; recipients.add(); }}>Add recipient</button>}
    </div>
  );
}
