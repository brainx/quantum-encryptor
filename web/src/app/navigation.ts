import { createContext } from "react";
import type { LargeFileMode } from "../api/largeFiles";
import type { IconName } from "../components/Icon";

export type View = "encrypt" | "batch-encrypt" | "decrypt" | "batch-decrypt" | "large-files" | "generate" | "change-password" | "inspect" | "verify-file" | "batch-verify" | "recover-public" | "keys" | "recipients";

type Section = {
  id: View;
  label: string;
  icon: IconName;
  batch?: View;
  operation?: LargeFileMode;
};

export const sections: Section[] = [
  { id: "encrypt", label: "Encrypt", icon: "lock", batch: "batch-encrypt", operation: "encrypt" },
  { id: "decrypt", label: "Decrypt", icon: "unlock", batch: "batch-decrypt", operation: "decrypt" },
  { id: "verify-file", label: "Verify", icon: "verify", batch: "batch-verify", operation: "verify" },
  { id: "keys", label: "My keys", icon: "keys" },
  { id: "recipients", label: "Recipients", icon: "users" }
];

export function sectionFor(view: View, mode: LargeFileMode): Section {
  return sections.find(section => view === "large-files"
    ? section.operation === mode
    : section.id === view || section.batch === view) ?? sections[3];
}

export const NavigationContext = createContext<{
  section: Section;
  activeView: View;
  navigate: (next: View) => void;
} | null>(null);
