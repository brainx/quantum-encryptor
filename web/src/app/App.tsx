import { AppShell } from "./AppShell";
import { RecipientProvider } from "../features/recipients/RecipientBook";
import { ActiveWorkflow } from "./ActiveWorkflow";
import { useEngineHealth } from "./useEngineHealth";
import { useWorkflowNavigation } from "./useWorkflowNavigation";

export default function App() {
  const { health, healthError, retry } = useEngineHealth();
  const { activeView, navigate, largeMode, setLargeMode, onPendingChange, onRecoveryChange } = useWorkflowNavigation();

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
    <RecipientProvider health={health}>
      <AppShell activeView={activeView} health={health} onNavigate={navigate} largeMode={largeMode}>
        <ActiveWorkflow
          view={activeView}
          health={health}
          onNavigate={navigate}
          largeMode={largeMode}
          onModeChange={setLargeMode}
          onPendingChange={onPendingChange}
          onRecoveryChange={onRecoveryChange}
        />
      </AppShell>
    </RecipientProvider>
  );
}
