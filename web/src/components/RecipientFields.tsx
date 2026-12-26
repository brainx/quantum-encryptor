import { useLayoutEffect, useRef } from "react";
import { Identity, RecipientPicker } from "../features/recipients/RecipientBook";
import styles from "../features/recipients/RecipientBook.module.css";
import type { useRecipients } from "../hooks/useRecipients";
import { formatBytes } from "../lib/format";
import { recipientFingerprintError } from "../lib/recipientFingerprint";
import { FilePicker } from "./FilePicker";
import { Icon } from "./Icon";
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
    <div className={multiple && !rows.some(row => row.savedName) ? "recipient-fields recipient-group" : "recipient-fields"}>
      <div className={styles.between}>
        <h2 className={styles.heading}>Recipients <small>{rows.filter(row => row.file).length} / {limit}</small></h2>
        <div className={styles.between}>
          <RecipientPicker recipients={recipients} disabled={disabled} />
          {rows.length < limit && <button className={styles.link} type="button" disabled={disabled}
            onClick={() => { focusIndex.current = rows.length; recipients.add(); }}><Icon name="plus" />Add recipient</button>}
        </div>
      </div>
      {multiple && <div className="recipient-summary">
        <p role="status"><strong>{rows.length} recipients</strong> · Each can open the entire file independently. Include your own key if you need access.</p>
        {rows.some(row => !row.savedName) && <p className="field-hint" id={hintId}>Compare each fingerprint over a separate trusted channel. Paste an expected fingerprint below to check for a match. A match alone does not verify identity.</p>}
      </div>}
      {rows.map((row, index) => {
        const number = index + 1;
        const suffix = index ? `-${number}` : "";
        const label = index ? `Recipient ${number} public key` : "Recipient public key";
        const remove = () => {
          focusIndex.current = Math.max(0, Math.min(index, rows.length - 2));
          recipients.remove(row.id);
        };
        if (row.savedName) {
          const error = row.error || recipientFingerprintError(row.expected, row.fingerprint, recipients.supportsFingerprint);
          return <div key={row.id} className={styles.card}>
            <div className={styles.row}>
              <details className={styles.details}>
                <summary className={styles.person} id={`${id}-public-key${suffix}`}>
                  <Identity name={row.savedName} fingerprint={row.expected} verified={row.fingerprint === row.expected && !error} />
                  <Icon name="down" />
                </summary>
                <p>Saved fingerprint · <bdi>{row.file?.name}</bdi></p>
                <code className={styles.fingerprint}>{row.expected}</code>
              </details>
              <button type="button" className={styles.link} disabled={disabled} aria-label={`Remove recipient ${number}`}
                onClick={remove}><Icon name="close" /></button>
            </div>
            {row.loading && <p role="status">Inspecting recipient key.</p>}
            {error && <p className="field-error" role="alert">{error}</p>}
          </div>;
        }
        return (
          <div className="recipient-row" key={row.id} role="group" aria-label={`Recipient ${number}`}>
            {multiple && <div className="recipient-actions">
              <strong>Recipient {number}</strong>
              <button type="button" disabled={disabled} aria-label={`Remove recipient ${number}`}
                onClick={remove}>Remove</button>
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
    </div>
  );
}
