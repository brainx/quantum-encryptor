import { useContext, type ReactNode } from "react";
import { ModePicker } from "../app/AppShell";
import { NavigationContext } from "../app/navigation";
import { Icon } from "./Icon";
import type { Capability } from "../api";
import type { WorkflowPhase } from "../lib/workflow";
import { Notice } from "./Notice";

export type WorkflowLayoutProps = {
  title: string;
  description: string;
  phase: WorkflowPhase;
  capability: Capability;
  busy?: boolean;
  children: ReactNode;
};

const phaseLabels: Record<WorkflowPhase, string> = {
  select: "Select",
  review: "Review",
  complete: "Complete"
};

export function WorkflowLayout({ title, description, phase, capability, busy = false, children }: WorkflowLayoutProps) {
  const nav = useContext(NavigationContext);
  return (
    <section aria-busy={busy || undefined} className="workflow-layout">
      {nav?.section.id === "keys" && (
        <button className="workflow-back" type="button" onClick={() => nav.navigate("keys")}>
          <Icon name="back" /> Back to my keys
        </button>
      )}
      <header className="workflow-header">
        <h1>{title}</h1>
        <ModePicker />
        <p className={nav?.section.operation ? "visually-hidden" : undefined}>{description}</p>
      </header>
      <ol aria-label="Workflow progress" className="workflow-phases visually-hidden">
        {(Object.keys(phaseLabels) as WorkflowPhase[]).map((value) => (
          <li aria-current={phase === value ? "step" : undefined} className={phase === value ? "is-current" : undefined} key={value}>
            {phaseLabels[value]}
          </li>
        ))}
      </ol>
      {!capability.available && <Notice kind="warning" title="Unavailable">{capability.reason}</Notice>}
      <div className="workflow-content">{children}</div>
    </section>
  );
}
