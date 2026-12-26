import { createContext, useState } from "react";
import { inspectKey, type Health, type InspectKeyOperation, type RecipientKey } from "../../api";

export type Contact = RecipientKey & { name: string; verified: boolean };
export type Group = { name: string; members: string[] };

// Public keys and human trust decisions last for this page only. Never persist
// them or infer trust from a file name, an algorithm match, or a successful parse.
export function useBookState(health: Health, inspect: InspectKeyOperation = inspectKey) {
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);

  function save(contact: Contact, previous?: Contact) {
    if (!previous) {
      setContacts(current => [...current, contact]);
      return;
    }
    setContacts(current => current.map(person => person === previous ? contact : person));
    if (previous.fingerprint !== contact.fingerprint) {
      setGroups(current => current.map(group => ({
        ...group,
        members: group.members.map(id => id === previous.fingerprint ? contact.fingerprint : id)
      })));
    }
  }

  function remove(contact: Contact) {
    setContacts(current => current.filter(person => person !== contact));
    setGroups(current => current.map(group => ({
      ...group,
      members: group.members.filter(id => id !== contact.fingerprint)
    })).filter(group => group.members.length > 0));
  }

  return { contacts, groups, setGroups, health, inspect, save, remove };
}

export type Book = ReturnType<typeof useBookState>;
export const BookContext = createContext<Book | null>(null);

export function toggleMembers(selected: string[], ids: string[]) {
  return ids.every(id => selected.includes(id))
    ? selected.filter(id => !ids.includes(id))
    : [...new Set([...selected, ...ids])];
}
