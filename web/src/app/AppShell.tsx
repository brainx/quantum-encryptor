import { useContext, useRef, useState, type ReactNode } from "react";
import type { Health } from "../api";
import type { LargeFileMode } from "../api/largeFiles";
import { CapabilityStatus } from "../components/CapabilityStatus";
import { BrandMark, Icon, type IconName } from "../components/Icon";
import { NavigationContext, sectionFor, sections, type View } from "./navigation";
import styles from "./Workspace.module.css";

export type AppShellProps = {
  activeView: View;
  health: Health;
  largeMode?: LargeFileMode;
  onNavigate: (view: View) => void;
  children: ReactNode;
};

export function AppShell({ activeView, health, largeMode = "encrypt", onNavigate, children }: AppShellProps) {
  const section = sectionFor(activeView, largeMode);
  const [menu, setMenu] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);

  function closeMenu() {
    if (menu) {
      setMenu(false);
      toggle.current?.focus();
    }
  }

  function navigate(view: View) {
    closeMenu();
    onNavigate(view);
  }

  return (
    <div className={styles.shell}>
      <aside className={styles.rail} onKeyDown={event => {
        if (event.key === "Escape") closeMenu();
      }}>
        <div className={styles.brand}>
          <BrandMark />
          <div><strong>Quantum</strong><small>Encryptor</small></div>
          <button ref={toggle} type="button" className={styles.toggle}
            aria-label={menu ? "Close navigation" : "Open navigation"} aria-expanded={menu}
            aria-controls="workspace-navigation" onClick={() => setMenu(!menu)}>
            <Icon name={menu ? "close" : "menu"} />
          </button>
        </div>
        <div id="workspace-navigation" className={styles.navigation} data-open={menu}>
          <nav aria-label="Workflows">
            {["Files", "Key management"].map((group, index) => (
              <div key={group}>
                <p>{group}</p>
                {sections.filter(item => Boolean(item.operation) === (index === 0)).map(item => (
                  <button type="button" key={item.id} aria-current={section.id === item.id ? "page" : undefined}
                    onClick={item.operation && section.id === item.id ? closeMenu : () => navigate(item.id)}>
                    <Icon name={item.icon} />{item.label}
                  </button>
                ))}
              </div>
            ))}
          </nav>
          <CapabilityStatus health={health} />
        </div>
      </aside>
      <main className={styles.main}>
        <NavigationContext.Provider value={{ section, activeView, navigate }}>
          {children}
        </NavigationContext.Provider>
      </main>
    </div>
  );
}

export function ModePicker() {
  const nav = useContext(NavigationContext);
  if (!nav?.section.batch) return null;
  const modes: [View, string, IconName][] = [
    [nav.section.id, "Single", "file"],
    [nav.section.batch, "Batch", "batch"],
    ["large-files", "Large file", "large"]
  ];
  return (
    <div className={styles.modes} role="group" aria-label="File mode">
      {modes.map(([view, label, icon]) => (
        <button type="button" key={view} aria-pressed={nav.activeView === view} onClick={() => nav.navigate(view)}>
          <Icon name={icon} />{label}
        </button>
      ))}
    </div>
  );
}
