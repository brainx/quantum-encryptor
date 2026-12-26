import { screen } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";

type FileAction = `${"Encrypt" | "Decrypt" | "Verify"} ${"file" | "batch" | "large file"}`;

export async function confirmReview(user: UserEvent, action: FileAction) {
  const operation = action.startsWith("Encrypt") ? "encryption" : action.startsWith("Decrypt") ? "decryption" : "verification";
  await user.click(screen.getByRole("button", { name: `Review ${operation}` }));
  await user.click(screen.getByRole("button", { name: action }));
}
