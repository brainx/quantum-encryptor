import { useCallback, useLayoutEffect, useState } from "react";
import { readLargeFileRecovery } from "../lib/largeFileRecovery";
import type { LargeFileMode } from "../api/largeFiles";
import { sectionFor, type View } from "./navigation";

const leaveMessages: Partial<Record<View, string>> = {
  generate: "Generated keys are still available. Leave this workflow and clear them?",
  "batch-encrypt": "Encrypted files are waiting to be downloaded. Leave this workflow and clear them?",
  "batch-decrypt": "Decrypted files are still available in this tab. Leave this workflow and clear them?",
  "change-password": "The updated private key is still available. Leave this workflow and clear it?",
  "large-files": "A large-file operation or temporary result is still available. Leave and request cleanup? Interrupted cleanup will finish when the job expires.",
  "batch-verify": "Batch verification is running or its report has not been downloaded. Leave and discard this batch?"
};

export function useWorkflowNavigation() {
  const [activeView, setActiveView] = useState<View>(() => readLargeFileRecovery() ? "large-files" : "encrypt");
  const [pendingView, setPendingView] = useState<View | null>(null);
  const [canRecover, onRecoveryChange] = useState(false);
  const [largeMode, setLargeMode] = useState<LargeFileMode>("encrypt");

  // A departing workflow's cleanup must never clear a new workflow's warning.
  const onPendingChange = useCallback((pending: boolean) => {
    setPendingView(current => pending ? activeView : current === activeView ? null : current);
  }, [activeView]);

  const recoverable = activeView === "large-files" && canRecover;
  const warning = pendingView === activeView && !recoverable ? leaveMessages[activeView] : undefined;

  useLayoutEffect(() => {
    if (!warning) return;
    function warnBeforeUnload(event: BeforeUnloadEvent) {
      event.preventDefault();
      event.returnValue = true;
    }
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => window.removeEventListener("beforeunload", warnBeforeUnload);
  }, [warning]);

  function navigate(nextView: View) {
    if (nextView === activeView || (warning && !window.confirm(warning))) return;
    if (nextView === "large-files") {
      setLargeMode(sectionFor(activeView, largeMode).operation ?? "encrypt");
    }
    setPendingView(null);
    onRecoveryChange(false);
    setActiveView(nextView);
  }

  return { activeView, navigate, largeMode, setLargeMode, onPendingChange, onRecoveryChange };
}
