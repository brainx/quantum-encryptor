import { useContext, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import type { Health, InspectKeyOperation } from "../../api";
import { recipientLimit } from "../../api/client";
import { Icon } from "../../components/Icon";
import type { useRecipients } from "../../hooks/useRecipients";
import { formatBytes } from "../../lib/format";
import { BookContext, toggleMembers, useBookState, type Book, type Contact, type Group } from "./book";
import { KeyEditor } from "./KeyEditor";
import styles from "./RecipientBook.module.css";

type ProviderProps = { health: Health; inspect?: InspectKeyOperation; children: ReactNode };
type Selection = { ids: string[]; toggle: (ids: string[]) => void };

export function RecipientProvider({ health, inspect, children }: ProviderProps) {
  const book = useBookState(health, inspect);
  return <BookContext.Provider value={book}>{children}</BookContext.Provider>;
}

export function Identity({ name, fingerprint, verified }: Pick<Contact, "name" | "fingerprint" | "verified">) {
  const initials = name.split(/\s+/).slice(0, 2).map(word => Array.from(word)[0]).join("").toUpperCase();
  return <>
    <span className={styles.avatar} aria-hidden="true">{initials}</span>
    <span className={styles.copy}>
      <strong><bdi>{name}</bdi></strong>
      <code>{fingerprint.slice(-64, -56)}…{fingerprint.slice(-8)}</code>
    </span>
    <span className={verified ? styles.verified : styles.status}>
      <Icon name={verified ? "verify" : "info"} /> {verified ? "Verified" : "Unverified"}
    </span>
  </>;
}

function People({ contacts, selection, open }: {
  contacts: Contact[]; selection?: Selection; open?: (person: Contact) => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const visible = contacts.filter(person =>
    (filter === "all" || (filter === "verified") === person.verified) &&
    [person.name, person.fingerprint].some(text => text.toLowerCase().includes(query.trim().toLowerCase())));

  if (!contacts.length) return <p className={styles.empty}>Add a public key to start your address book.</p>;
  return <div className={styles.stack}>
    <div className={styles.search}>
      <label><Icon name="search" />
        <input type="search" aria-label="Search recipients" placeholder="Search recipients" autoComplete="off"
          value={query} onChange={event => setQuery(event.target.value)} />
      </label>
      <select aria-label="Filter by key status" value={filter} onChange={event => setFilter(event.target.value)}>
        <option value="all">All keys</option>
        <option value="verified">Verified</option>
        <option value="unverified">Unverified</option>
      </select>
    </div>
    {!visible.length && <p role="status">No recipients found.</p>}
    <div>
      {visible.map(person => <div key={person.fingerprint} className={styles.row}>
        {selection && <input type="checkbox" aria-label={`Select ${person.name}`} disabled={!person.verified}
          checked={selection.ids.includes(person.fingerprint)} onChange={() => selection.toggle([person.fingerprint])} />}
        {open ? <button className={styles.person} type="button" onClick={() => open(person)}>
          <Identity {...person} /><Icon name="right" />
        </button> : <span className={styles.person}><Identity {...person} /></span>}
      </div>)}
    </div>
  </div>;
}

function GroupEditor({ book, group, choosing, onClose }: { book: Book; group: Group | null; choosing: boolean; onClose: () => void }) {
  const [name, setName] = useState(group?.name ?? "");
  const [members, setMembers] = useState(group?.members ?? []);
  const duplicate = book.groups.some(other => other !== group && other.name.toLowerCase() === name.trim().toLowerCase());
  const limit = recipientLimit(book.health);
  const allowed = name.trim() && !duplicate && members.length > 0 && members.length <= limit;
  const Heading = choosing ? "h2" : "h1";

  function save() {
    if (!allowed) return;
    const updated = { name: name.trim(), members };
    book.setGroups(current => group ? current.map(item => item === group ? updated : item) : [...current, updated]);
    onClose();
  }

  return <div className={styles.stack}>
    <button className={styles.link} type="button" onClick={onClose}><Icon name="back" /> Groups</button>
    <Heading className={styles.title}>{group ? "Edit group" : "New group"}</Heading>
    <label className={styles.field}>Group name
      <input maxLength={40} autoComplete="off" value={name} onChange={event => setName(event.target.value)} />
    </label>
    {duplicate && <p role="alert" className={styles.warning}>This group name is already in use.</p>}
    <p>Choose up to {limit} verified recipients.</p>
    <People contacts={book.contacts} selection={{ ids: members, toggle: ids => setMembers(toggleMembers(members, ids)) }} />
    {members.length > limit && <p role="alert" className={styles.warning}>Remove {members.length - limit} to save this group.</p>}
    <button type="button" className={styles.primary} onClick={save} disabled={!allowed}>Save group <Icon name="check" /></button>
    {group && <button className={styles.link} type="button" onClick={() => {
      if (window.confirm(`Remove the group ${group.name}? Individual recipients will stay available.`)) {
        book.setGroups(existing => existing.filter(item => item !== group));
        onClose();
      }
    }}>Remove group</button>}
  </div>;
}

function Directory({ book, selection, children }: { book: Book; selection?: Selection; children: ReactNode }) {
  const [groups, setGroups] = useState(false);
  const [person, setPerson] = useState<Contact | null>();
  const [group, setGroup] = useState<Group | null>();
  const heading = selection ? "Choose recipients" : "Recipients";
  const Heading = selection ? "h2" : "h1";
  const { health, contacts } = book;
  if (!health.capabilities.inspect.available || !health.supportsRecipientFingerprint) {
    return <div className={styles.stack}>
      <Heading className={styles.title}>{heading}</Heading>
      <p role="alert">This address book needs a local service with public key inspection and fingerprint checks.</p>
    </div>;
  }
  if (person !== undefined) return <KeyEditor book={book} person={person ?? undefined}
    choosing={Boolean(selection)} onClose={() => setPerson(undefined)} />;
  if (group !== undefined) return <GroupEditor book={book} group={group} choosing={Boolean(selection)} onClose={() => setGroup(undefined)} />;

  return <div className={styles.stack}>
    <div className={styles.between}>
      <div>
        <Heading className={styles.title}>{heading}</Heading>
        <p>{selection ? "Select verified people or a group." : "Public keys and groups stay in this tab until you reload or close it."}</p>
      </div>
      <button className={styles.secondary} type="button" onClick={() => groups ? setGroup(null) : setPerson(null)}
        disabled={groups && !contacts.some(contact => contact.verified)}>
        <Icon name="plus" /> {groups ? "New group" : "Add key"}
      </button>
    </div>
    <div className={styles.tabs}>
      <button type="button" aria-pressed={!groups} onClick={() => setGroups(false)}><Icon name="users" /> People</button>
      <button type="button" aria-pressed={groups} onClick={() => setGroups(true)}><Icon name="folder" /> Groups</button>
    </div>
    {groups ? <div className={styles.groups}>
      {!book.groups.length && <p className={styles.empty}>Verify recipients individually, then create a group to select them together.</p>}
      {book.groups.map(item => {
        const chosen = selection && item.members.every(id => selection.ids.includes(id));
        return <button key={item.name} type="button" aria-pressed={chosen}
          onClick={() => selection ? selection.toggle(item.members) : setGroup(item)}>
          <Icon name="users" />
          <span className={styles.copy}>
            <strong><bdi>{item.name}</bdi></strong>
            <span>{contacts.filter(contact => item.members.includes(contact.fingerprint)).map(contact => contact.name).join(", ")}</span>
          </span>
          <Icon name={chosen ? "check" : "right"} />
        </button>;
      })}
    </div> : <People contacts={contacts} selection={selection} open={setPerson} />}
    {children}
  </div>;
}

export function RecipientsWorkflow({ onEncrypt }: { onEncrypt: () => void }) {
  const book = useContext(BookContext);
  if (!book) return null;
  return <Directory book={book}>
    <button type="button" className={styles.primary} onClick={onEncrypt}>Go to encryption <Icon name="lock" /></button>
  </Directory>;
}

type PickerProps = { recipients: ReturnType<typeof useRecipients>; disabled: boolean };

function Picker({ book, recipients, close }: Omit<PickerProps, "disabled"> & { book: Book; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [ids, setIds] = useState(() => recipients.rows.filter(row => row.savedName).map(row => row.expected));
  const selected = book.contacts.filter(contact => ids.includes(contact.fingerprint));
  const count = recipients.manual.length + selected.length;
  const bytes = [...recipients.manual, ...selected].reduce((sum, row) => sum + (row.file?.size ?? 0), 0);
  const error = count > recipients.limit ? `Select up to ${recipients.limit} recipients including manually chosen keys.`
    : bytes > book.health.maxPemBytes ? `Combined keys exceed ${formatBytes(book.health.maxPemBytes)}.`
    : recipients.rows.some(row => !row.savedName && row.fingerprint && ids.includes(row.fingerprint))
      ? "One of these keys was already selected manually." : null;

  useLayoutEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);

  return createPortal(<dialog className={styles.dialog} aria-label="Choose recipients" ref={dialog} onCancel={close}>
    <button type="button" className={styles.link} onClick={close}><Icon name="back" /> Back to file</button>
    <Directory book={book} selection={{ ids, toggle: next => setIds(toggleMembers(ids, next)) }}>
      {error && <p role="alert" className={styles.warning}>{error}</p>}
      <div className={styles.bar}>
        <strong role="status">{count} of {recipients.limit} selected</strong>
        <button type="button" className={styles.primary} disabled={Boolean(error) || !count} onClick={() => {
          recipients.chooseSaved(selected);
          close();
        }}>Use selection <Icon name="arrow" /></button>
      </div>
    </Directory>
  </dialog>, document.body);
}

export function RecipientPicker({ recipients, disabled }: PickerProps) {
  const [open, setOpen] = useState(false);
  const book = useContext(BookContext);
  if (!book || !book.health.supportsRecipientFingerprint || !book.health.capabilities.inspect.available) return null;
  return <>
    <button type="button" className={styles.link} disabled={disabled || recipients.inspecting} onClick={() => setOpen(true)}>
      <Icon name="users" /> Address book
    </button>
    {open && !disabled && <Picker recipients={recipients} book={book} close={() => setOpen(false)} />}
  </>;
}
