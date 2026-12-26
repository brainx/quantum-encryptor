import type { View } from "../../app/navigation";
import { Icon, type IconName } from "../../components/Icon";
import styles from "./KeyTools.module.css";

const tools: {view: View; icon: IconName; title: string; detail: string}[] = [
  { view: "generate", icon: "keys", title: "Generate keys", detail: "Create a public key and a password-protected private key." },
  { view: "inspect", icon: "eye", title: "Inspect key", detail: "Check the key type, algorithm and public fingerprint." },
  { view: "recover-public", icon: "unlock", title: "Recover public key", detail: "Rebuild a public key from your encrypted private key." },
  { view: "change-password", icon: "lock", title: "Change password", detail: "Protect a new copy of your private key." }
];

export function KeyTools({ onNavigate }: { onNavigate: (view: View) => void }) {
  return (
    <section className={styles.tools}>
      <header><h1>My keys</h1><p>Manage your own keys separately from recipients.</p></header>
      <h2>Key tools</h2>
      {tools.map(({ view, icon, title, detail }) => (
        <button key={view} type="button" onClick={() => onNavigate(view)} aria-label={title} aria-describedby={view + "-description"}>
          <span><Icon name={icon} /></span>
          <span>{title}<small id={view + "-description"}>{detail}</small></span>
          <Icon name="right" />
        </button>
      ))}
      <p className={styles.note}><Icon name="lock" />Share only your public key. Keep your encrypted private key and password to yourself.</p>
    </section>
  );
}
