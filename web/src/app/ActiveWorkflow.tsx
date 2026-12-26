import type { Health } from "../api/contracts";
import type { LargeFileMode } from "../api/largeFiles";
import { KeyTools } from "../features/keys/KeyTools";
import { RecipientsWorkflow } from "../features/recipients/RecipientBook";
import { DecryptWorkflow } from "../features/decrypt/DecryptWorkflow";
import { BatchDecryptWorkflow } from "../features/decrypt/BatchDecryptWorkflow";
import { EncryptWorkflow } from "../features/encrypt/EncryptWorkflow";
import { BatchEncryptWorkflow } from "../features/encrypt/BatchEncryptWorkflow";
import { GenerateKeysWorkflow } from "../features/generate/GenerateKeysWorkflow";
import { InspectKeyWorkflow } from "../features/inspect/InspectKeyWorkflow";
import { ChangeKeyPasswordWorkflow } from "../features/keys/ChangeKeyPasswordWorkflow";
import { RecoverPublicKeyWorkflow } from "../features/keys/RecoverPublicKeyWorkflow";
import { VerifyFileWorkflow } from "../features/inspect/VerifyFileWorkflow";
import { BatchVerifyWorkflow } from "../features/inspect/BatchVerifyWorkflow";
import { LargeFilesWorkflow } from "../features/large-files/LargeFilesWorkflow";
import type { View } from "./navigation";

type Props = {
  view: View;
  health: Health;
  onNavigate: (view: View) => void;
  largeMode: LargeFileMode;
  onModeChange: (mode: LargeFileMode) => void;
  onPendingChange: (pending: boolean) => void;
  onRecoveryChange: (recoverable: boolean) => void;
};

export function ActiveWorkflow({ view, health, onNavigate, largeMode, onModeChange, onPendingChange, onRecoveryChange }: Props) {
  switch (view) {
    case "encrypt":
      return <EncryptWorkflow health={health} />;
    case "batch-encrypt":
      return <BatchEncryptWorkflow health={health} onPendingResultsChange={onPendingChange} />;
    case "decrypt":
      return <DecryptWorkflow health={health} />;
    case "batch-decrypt":
      return <BatchDecryptWorkflow health={health} onPendingResultsChange={onPendingChange} />;
    case "large-files":
      return <LargeFilesWorkflow health={health} initialMode={largeMode} onModeChange={onModeChange}
        onSensitiveResultChange={onPendingChange} onRecoveryChange={onRecoveryChange} />;
    case "keys":
      return <KeyTools onNavigate={onNavigate} />;
    case "recipients":
      return <RecipientsWorkflow onEncrypt={() => onNavigate("encrypt")} />;
    case "generate":
      return <GenerateKeysWorkflow health={health} onSensitiveResultChange={onPendingChange} />;
    case "inspect":
      return <InspectKeyWorkflow health={health} />;
    case "verify-file":
      return <VerifyFileWorkflow health={health} />;
    case "batch-verify":
      return <BatchVerifyWorkflow health={health} onPendingResultsChange={onPendingChange} />;
    case "recover-public":
      return <RecoverPublicKeyWorkflow health={health} />;
    case "change-password":
      return <ChangeKeyPasswordWorkflow health={health} onSensitiveResultChange={onPendingChange} />;
  }
}
