import { useEffect, useState } from "react";
import { FilePicker } from "../../components/FilePicker";
import { Icon } from "../../components/Icon";
import { useKeyInspection } from "../../hooks/useKeyInspection";
import { keyError } from "../../hooks/useRecipients";
import { formatBytes } from "../../lib/format";
import type { Book, Contact } from "./book";
import { qrAvailable, readQr } from "./qr";
import styles from "./RecipientBook.module.css";

type Props = {
  book: Book;
  person?: Contact;
  choosing: boolean;
  onClose: () => void;
};

function Fingerprint({ label, value }: { label: string; value: string }) {
  return <div className={styles.card}>
    <strong>{label}</strong>
    <code className={styles.fingerprint}>{value}</code>
  </div>;
}

export function KeyEditor({ book, person, choosing, onClose }: Props) {
  const { health, contacts, inspect } = book;
  const [name, setName] = useState(person?.name ?? "");
  const [file, setFile] = useState<File | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [replacing, setReplacing] = useState(false);
  const [qr, setQr] = useState(false);
  const [reader, setReader] = useState<Awaited<ReturnType<typeof qrAvailable>>>(null);
  const [image, setImage] = useState<File | null>(null);
  const [qrError, setQrError] = useState(false);
  const importing = !person || replacing;
  const Heading = choosing ? "h2" : "h1";
  const { maxPemBytes } = health;
  const inspection = useKeyInspection(file, maxPemBytes, inspect);

  useEffect(() => {
    let current = true;
    void qrAvailable().then(detector => {
      if (current) setReader(() => detector);
    });
    return () => { current = false; };
  }, []);

  useEffect(() => {
    if (!reader || !image) return;
    let current = true;
    readQr(reader, image, maxPemBytes).then(pem => {
      if (!current) return;
      setFile(pem);
      setQrError(!pem);
    }, () => { if (current) setQrError(true); });
    return () => { current = false; };
  }, [reader, image, maxPemBytes]);

  function select(next: File | null, useQr: boolean) {
    setConfirmed(false);
    setQrError(false);
    setQr(useQr);
    setImage(useQr ? next : null);
    setFile(useQr ? null : next);
  }

  const error = file && !inspection.loading
    ? keyError({ file, inspection: inspection.result }, health) : null;
  const inspected = error || inspection.loading ? undefined : inspection.result?.keyInfo?.public_key_fingerprint;
  const fingerprint = importing ? inspected : person.fingerprint;
  const duplicate = fingerprint && importing && contacts.find(entry => entry.fingerprint === fingerprint);
  const duplicateName = !person && name.trim() && contacts.some(entry => entry.name.toLowerCase() === name.trim().toLowerCase());
  const ready = Boolean(name.trim() && fingerprint && !duplicate && !duplicateName &&
    (importing ? file && (!replacing || confirmed) : !person.verified && confirmed));

  function save() {
    const source = importing ? file : person.file;
    if (!ready || !source || !fingerprint) return;
    book.save({ file: source, name: name.trim(), fingerprint, verified: confirmed }, person);
    onClose();
  }

  return <div className={styles.stack}>
    <button className={styles.link} type="button" onClick={onClose}><Icon name="back" /> Back</button>
    <div>
      <Heading className={styles.title}>{person ? <bdi>{person.name}</bdi> : "Add a recipient"}</Heading>
      <p>{person ? person.file.name : "Import a public key. Private keys stay with their owners."}</p>
    </div>
    {importing && <>
      {reader && <div className={styles.tabs}>
        <button type="button" aria-pressed={!qr} onClick={() => select(null, false)}><Icon name="file" /> PEM file</button>
        <button type="button" aria-pressed={qr} onClick={() => select(null, true)}><Icon name="qr" /> QR image</button>
      </div>}
      <FilePicker id="book-public-key" file={qr ? image : file} onFile={next => select(next, qr)}
        label={qr ? "Public key QR image" : "Public PEM file"}
        accept={qr ? "image/png,image/jpeg" : ".pem,application/x-pem-file"}
        hint={`${qr ? "One public PEM code in a PNG or JPEG" : "Public PEM key"}, up to ${formatBytes(maxPemBytes)}`} />
      {qrError && <p className={styles.warning} role="alert">Could not read one public key. Check the image size and format or use a PEM file.</p>}
      {(inspection.loading || (image && !qrError && !file)) && <p role="status">Inspecting recipient key.</p>}
      {error && <p role="alert" className={styles.warning}>{error}</p>}
      {duplicate && <p role="alert" className={styles.warning}>This key already belongs to <bdi>{duplicate.name}</bdi>.</p>}
    </>}
    {replacing && person && <>
      {fingerprint && !duplicate && <div role="alert" className={styles.warning}>
        <strong><Icon name="warning" /> Key changed</strong>
        <p>Check the new fingerprint with <bdi>{person.name}</bdi> before replacing their key in every group.</p>
      </div>}
      <Fingerprint label="Saved fingerprint" value={person.fingerprint} />
    </>}
    {fingerprint && <Fingerprint label={replacing ? "New fingerprint" : "Public key fingerprint"} value={fingerprint} />}
    {!person && <>
      <label className={styles.field}>Display name
        <input value={name} onChange={event => { setName(event.target.value); setConfirmed(false); }}
          maxLength={40} autoComplete="off" />
      </label>
      {duplicateName && <p role="alert" className={styles.warning}>Name already in use. Open that recipient to replace their key.</p>}
    </>}
    {person?.verified && !replacing ? <strong className={styles.verified}><Icon name="verify" /> Verified</strong> : <>
      {fingerprint && !duplicate && <div>
        <p>Compare the full fingerprint with the owner over a separate trusted channel, such as a phone call.</p>
        <label className={styles.check}>
          <input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />
          I checked this fingerprint with its owner.
        </label>
      </div>}
      {!person && <p>Unverified keys cannot be selected from the address book.</p>}
      <button type="button" disabled={!ready} className={styles.primary} onClick={save}>
        {replacing ? "Accept replacement" : person ? "Mark as verified" : "Save recipient"} <Icon name="verify" />
      </button>
    </>}
    {person && !choosing && !replacing && <div className={styles.between}>
      <button className={styles.secondary} type="button" onClick={() => { setConfirmed(false); setReplacing(true); }}>
        <Icon name="swap" /> Replace key
      </button>
      <button className={styles.link} type="button" onClick={() => {
        if (window.confirm(`Remove ${person.name} from this tab and all groups? Empty groups will be removed.`)) {
          book.remove(person);
          onClose();
        }
      }}>Remove recipient</button>
    </div>}
  </div>;
}
