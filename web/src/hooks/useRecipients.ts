import { useEffect, useRef, useState } from "react";
import { inspectKey, type EncryptionKeys, type Health, type InspectKeyOperation, type KeyInspectResult, type RecipientKey } from "../api";
import { recipientLimit } from "../api/client";
import type { Contact } from "../features/recipients/book";
import { isPublicKeyFingerprint, recipientFingerprintError } from "../lib/recipientFingerprint";

type Recipient = {
  id: number;
  file: File | null;
  expected: string;
  savedName?: string;
  inspection?: KeyInspectResult | null;
  selectionError?: string;
};

function emptyRecipient(id: number): Recipient {
  return { id, file: null, expected: "" };
}

export function keyError(row: Pick<Recipient, "file" | "inspection" | "selectionError">, health: Health) {
  if (row.selectionError) return row.selectionError;
  if (!row.file) return null;
  if (row.file.size > health.maxPemBytes) return `This key file exceeds the ${health.maxPemBytes.toLocaleString()} byte limit.`;
  if (row.inspection === undefined) return null;
  if (!row.inspection?.ok || !row.inspection.keyInfo) return "The recipient key could not be inspected.";
  const info = row.inspection.keyInfo;
  if (info.key_type !== "public") return "A public key is required to encrypt files.";
  if (info.kem !== health.kem) return `This public key uses ${info.kem}; encryption requires ${health.kem}.`;
  if (!isPublicKeyFingerprint(info.public_key_fingerprint)) return "The recipient public key did not provide a valid fingerprint.";
  return null;
}

export function useRecipients(health: Health, inspect: InspectKeyOperation = inspectKey, onChange?: () => void) {
  const [recipients, setRecipients] = useState<Recipient[]>(() => [emptyRecipient(0)]);
  const nextId = useRef(1);
  const limit = recipientLimit(health);
  const supportsFingerprint = health.supportsRecipientFingerprint === true;
  const multiple = recipients.length > 1;
  const totalBytes = recipients.reduce((total, row) => total + (row.file?.size ?? 0), 0);
  const exceedsBudget = multiple && totalBytes > health.maxPemBytes;

  // The local service has one worker. Inspect new selections one at a time,
  // and never reuse a result after the corresponding file has changed.
  const canInspect = !exceedsBudget && health.capabilities.encrypt.available;
  const pending = canInspect ? recipients.find(row =>
    row.file && row.file.size <= health.maxPemBytes && row.inspection === undefined) : null;
  const pendingId = pending?.id;
  const pendingFile = pending?.file;
  useEffect(() => {
    if (!pendingFile) return;
    const controller = new AbortController();
    function finish(inspection: KeyInspectResult | null) {
      if (controller.signal.aborted) return;
      setRecipients(current => current.map(row =>
        row.id === pendingId && row.file === pendingFile ? { ...row, inspection: inspection ?? null } : row));
    }
    inspect(pendingFile, controller.signal).then(finish, () => finish(null));
    return () => controller.abort();
  }, [pendingFile, pendingId, inspect]);

  const checked: RecipientKey[] = [];
  const seen = new Set<string>();
  const rows = recipients.map(row => {
    let error = keyError(row, health);
    const fingerprint = error ? null : row.inspection?.keyInfo?.public_key_fingerprint ?? null;
    const mismatch = recipientFingerprintError(row.expected, fingerprint, supportsFingerprint);
    if (fingerprint && row.file) {
      if (seen.has(fingerprint)) {
        error = "This key is already in the recipient list. Choose another key or remove this recipient.";
      } else if (!mismatch) {
        checked.push({ file: row.file, fingerprint: row.expected.trim() || fingerprint });
      }
      seen.add(fingerprint);
    }
    return { ...row, fingerprint, error, loading: pendingId === row.id };
  });
  const complete = !exceedsBudget && checked.length === rows.length && rows.length <= limit;
  const keys: EncryptionKeys | null = complete ? multiple ? { recipients: checked } : checked[0].file : null;

  function select(id: number, files: File[]) {
    const extra = files.slice(1, limit).map(file => ({ ...emptyRecipient(nextId.current++), file }));
    setRecipients(current => current.flatMap(row => {
      if (row.id !== id) return [row];
      const base = { ...emptyRecipient(id), expected: row.expected };
      if (current.length - 1 + files.length > limit) {
        const message = limit > 1 ? `Choose up to ${limit} recipient keys in total.` : "This service supports only one recipient.";
        return [{ ...base, selectionError: `${message} No keys from this selection were added.` }];
      }
      return [{ ...base, file: files[0] ?? null }, ...extra];
    }));
    onChange?.();
  }

  function add() {
    const row = emptyRecipient(nextId.current++);
    setRecipients(current => current.length < limit ? [...current, row] : current);
    onChange?.();
  }

  function remove(id: number) {
    setRecipients(current => current.length > 1 ? current.filter(row => row.id !== id) : [emptyRecipient(0)]);
    onChange?.();
  }

  // Only replace rows previously selected from the book. Never discard an
  // independently entered fingerprint, even before its PEM is selected.
  const manual = recipients.filter(row => !row.savedName && (row.file || row.expected.trim() || row.selectionError));
  function chooseSaved(contacts: Contact[]) {
    if (!supportsFingerprint || contacts.length + manual.length > limit || contacts.some(person => !person.verified)) return;
    const saved = contacts.map(person => ({
      id: nextId.current++, file: person.file, expected: person.fingerprint, savedName: person.name
    }));
    setRecipients(manual.length || saved.length ? [...manual, ...saved] : [emptyRecipient(0)]);
    onChange?.();
  }

  function setExpected(id: number, expected: string) {
    setRecipients(current => current.map(row => row.id === id && !row.savedName ? { ...row, expected } : row));
    onChange?.();
  }

  return {
    rows, limit, keys, multiple, exceedsBudget, supportsFingerprint, inspecting: Boolean(pending),
    expected: multiple ? undefined : rows[0].expected.trim() || undefined,
    add, remove, select, setExpected, chooseSaved, manual,
    reset: () => setRecipients([emptyRecipient(0)])
  };
}
