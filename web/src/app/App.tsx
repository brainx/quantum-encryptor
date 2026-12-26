import { AppShell } from "./AppShell";
import { ActiveWorkflow } from "./ActiveWorkflow";
import { useEngineHealth } from "./useEngineHealth";
import { useWorkflowNavigation } from "./useWorkflowNavigation";

export default function App() {
  const { health, healthError, retry } = useEngineHealth();
  const { activeView, navigate, onPendingChange, onRecoveryChange } = useWorkflowNavigation();

  if (!health) {
    return (
      <main aria-busy={!healthError || undefined} className="workflow-layout">
        {healthError ? (
          <>
            <h1>Local engine unavailable</h1>
            <p role="alert">{healthError}</p>
            <button onClick={retry} type="button">
              Retry
            </button>
          </>
        ) : (
          <p role="status">Loading local engine status.</p>
        )}
      </main>
    );
  }

  return (
    <AppShell activeView={activeView} health={health} onNavigate={navigate}>
      <ActiveWorkflow
        view={activeView}
        health={health}
        onPendingChange={onPendingChange}
        onRecoveryChange={onRecoveryChange}
      />
    </AppShell>
  );
}
