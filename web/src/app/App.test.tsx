import { StrictMode } from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { READY_HEALTH } from "../test/fixtures";
import type { DownloadResult, FileVerification } from "../api/contracts";
import { ApiError } from "../api/client";
import type { LargeFileJob, LargeFileMode } from "../api/largeFiles";
import { confirmReview } from "../components/ReviewForm.test-utils";
import App from "./App";
import { LARGE_FILE_RECOVERY_KEY } from "../lib/largeFileRecovery";

const TEST_PUBLIC_KEY_FINGERPRINT = `QE1-SHA3-256:${"a".repeat(64)}`;
const LARGE_FILE_HEALTH = { ...READY_HEALTH, largeFiles: {
  available: true, maxPlaintextBytes: 1024, maxEncryptedBytes: 2048, resultTtlSeconds: 60
} };

const client = vi.hoisted(() => ({
  fetchHealth: vi.fn(),
  generateKeys: vi.fn(),
  inspectKey: vi.fn(),
  encryptFile: vi.fn(),
  decryptFile: vi.fn(),
  changeKeyPassword: vi.fn(),
  verifyFile: vi.fn(),
  save: vi.fn()
}));

const largeJobs = vi.hoisted(() => ({
  create: vi.fn(), upload: vi.fn(), start: vi.fn(), status: vi.fn(), cancel: vi.fn(), clear: vi.fn(), abandon: vi.fn(), download: vi.fn()
}));

vi.mock("../api/largeFiles", async (importOriginal) => ({
  ...await importOriginal<typeof import("../api/largeFiles")>(), largeFileOperations: largeJobs
}));

function largeSnapshot(mode: LargeFileMode, state: LargeFileJob["state"]): LargeFileJob {
  return { id: "large-job", mode, state, phase: "processing", processedBytes: 3, totalBytes: 3,
    expiresAt: new Date(Date.now() + 60_000).toISOString(), ...(state === "complete" ? { result: { filename: "result.bin", bytes: 3 } } : {}) };
}

async function openKeyTool(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(screen.getByRole("button", { name: "My keys" }));
  await user.click(screen.getByRole("button", { name }));
}

async function openLargeFile(user: ReturnType<typeof userEvent.setup>, mode: "encrypt" | "decrypt") {
  client.fetchHealth.mockResolvedValue(LARGE_FILE_HEALTH);
  if (mode === "decrypt") client.inspectKey.mockResolvedValue({ ok: true,
    keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
  largeJobs.create.mockResolvedValue(largeSnapshot(mode, "awaiting_upload"));
  largeJobs.upload.mockResolvedValue(largeSnapshot(mode, "ready"));
  largeJobs.start.mockResolvedValue(largeSnapshot(mode, "complete"));
  largeJobs.status.mockResolvedValue(largeSnapshot(mode, "running"));
  largeJobs.cancel.mockResolvedValue(largeSnapshot(mode, "cancelled"));
  largeJobs.clear.mockResolvedValue({ ok: true });
  largeJobs.abandon.mockResolvedValue({ ok: true });
  render(<App />);
  await screen.findByRole("heading", { name: "Encrypt a file" });
  await user.click(screen.getByRole("button", { name: "Large file" }));
  if (mode === "decrypt") await user.selectOptions(screen.getByLabelText("Operation"), "decrypt");
  expect(screen.getByRole("button", { name: mode === "encrypt" ? "Encrypt" : "Decrypt" })).toHaveAttribute("aria-current", "page");
  await user.upload(screen.getByLabelText(mode === "encrypt" ? "File to encrypt" : "Encrypted file"), new File(["abc"], "file.bin"));
  await user.upload(screen.getByLabelText(mode === "encrypt" ? "Recipient public key" : "Private key", { exact: true }), new File(["PEM"], "key.pem"));
  if (mode === "decrypt") await user.type(screen.getByLabelText("Private key password", { exact: true }), "test private password");
  await waitFor(() => expect(screen.getByRole("button", { name: mode === "encrypt" ? "Review encryption" : "Review decryption" })).toBeEnabled());
}

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>();
  return {
    ...actual,
    fetchHealth: client.fetchHealth,
    generateKeys: client.generateKeys,
    inspectKey: client.inspectKey,
    encryptFile: client.encryptFile,
    decryptFile: client.decryptFile,
    changeKeyPassword: client.changeKeyPassword,
    verifyFile: client.verifyFile
  };
});

vi.mock("../lib/download", async (importOriginal) => ({
  ...await importOriginal<typeof import("../lib/download")>(),
  downloadBlob: client.save
}));

async function openBatchResults(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("heading", { name: "Encrypt a file" });
  await user.click(screen.getByRole("button", { name: "Batch" }));
  await screen.findByRole("heading", { name: "Encrypt multiple files" });
  await user.upload(screen.getByLabelText("Files to encrypt"), [
    new File(["alpha"], "alpha.txt"),
    new File(["beta"], "beta.txt")
  ]);
  await user.upload(screen.getByLabelText("Recipient public key"), new File(["public"], "recipient.pem"));
  await waitFor(() => expect(screen.getByRole("button", { name: "Review encryption" })).toBeEnabled());
  await confirmReview(user, "Encrypt batch");
  await screen.findByRole("button", { name: "Download beta.txt.pqc" });
}

async function openGeneratedKeys(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("heading", { name: "Encrypt a file" });
  await openKeyTool(user, "Generate keys");
  await screen.findByRole("heading", { name: "Generate keys" });
  await user.type(screen.getByLabelText("Private key password"), "correct horse battery staple");
  await user.type(screen.getByLabelText("Confirm private key password"), "correct horse battery staple");
  await user.click(screen.getByRole("button", { name: "Generate key pair" }));
  await screen.findByRole("button", { name: "Download public key" });
}

beforeEach(() => {
  window.sessionStorage.clear();
  Object.values(largeJobs).forEach((operation) => operation.mockReset());
  client.fetchHealth.mockReset();
  client.fetchHealth.mockResolvedValue(READY_HEALTH);
  client.generateKeys.mockReset();
  client.generateKeys.mockResolvedValue({
    ok: true,
    kem: READY_HEALTH.kem,
    publicPem: "PUBLIC-PEM",
    privatePem: "ENCRYPTED-PRIVATE-PEM",
    publicFilename: "recipient-public.pem",
    privateFilename: "recipient-private.pem",
    publicKeyFingerprint: TEST_PUBLIC_KEY_FINGERPRINT
  });
  client.inspectKey.mockReset();
  client.inspectKey.mockResolvedValue({
    ok: true,
    keyInfo: { kem: READY_HEALTH.kem, key_type: "public", public_key_fingerprint: TEST_PUBLIC_KEY_FINGERPRINT },
    display: {}
  });
  client.encryptFile.mockReset();
  client.encryptFile.mockImplementation((_file: File, _key: File, filename: string) =>
    Promise.resolve({ filename, blob: new Blob(["ciphertext"]) })
  );
  client.save.mockReset();
  client.decryptFile.mockReset();
  client.decryptFile.mockImplementation((_file: File, _key: File, _password: string, filename: string) =>
    Promise.resolve({ filename, blob: new Blob(["plaintext"]) })
  );
  client.changeKeyPassword.mockReset();
  client.changeKeyPassword.mockResolvedValue({
    ok: true, privatePem: "ENCRYPTED UPDATED PEM", privateFilename: "updated.pem",
    kem: READY_HEALTH.kem, publicKeyFingerprint: TEST_PUBLIC_KEY_FINGERPRINT
  });
  client.verifyFile.mockReset();
  client.verifyFile.mockResolvedValue({ ok: true, verified: true, kem: READY_HEALTH.kem,
    formatVersion: 4, bytesVerified: 3, publicKeyFingerprint: TEST_PUBLIC_KEY_FINGERPRINT });
});

describe("App", () => {
  it.each([
    ["Decrypt", "decrypt", "Decrypt multiple files"],
    ["Verify", "verify", "Verify multiple files"]
  ])("keeps %s selected across single, large file and batch modes", async (section, operation, heading) => {
    const user = userEvent.setup();
    client.fetchHealth.mockResolvedValue(LARGE_FILE_HEALTH);
    render(<App />);
    const workflow = await screen.findByRole("button", { name: section });
    await user.click(workflow);
    expect(screen.getByRole("button", { name: "Single" })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Large file" }));
    expect(screen.getByLabelText("Operation")).toHaveValue(operation);
    expect(workflow).toHaveAttribute("aria-current", "page");
    await user.click(workflow);
    expect(screen.getByRole("button", { name: "Large file" })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Batch" }));
    await user.click(workflow);
    expect(screen.getByRole("heading", { name: heading })).toBeVisible();
    expect(screen.getByRole("button", { name: "Batch" })).toHaveAttribute("aria-pressed", "true");
    expect(workflow).toHaveAttribute("aria-current", "page");
    expect(largeJobs.create).not.toHaveBeenCalled();
  });

  it("keeps the large-file review intact when the current sidebar section is clicked", async () => {
    const user = userEvent.setup();
    await openLargeFile(user, "decrypt");
    await user.click(screen.getByRole("button", { name: "Review decryption" }));
    await user.click(screen.getByRole("button", { name: "Decrypt" }));
    expect(screen.getByRole("region", { name: "Review decryption" })).toHaveTextContent("file.bin");
    expect(screen.getByRole("button", { name: "Decrypt large file" })).toBeEnabled();
    expect(largeJobs.create).not.toHaveBeenCalled();
  });

  it.each(["Encrypt", "Decrypt"])("protects the first active file in a %s batch until navigation is confirmed", async section => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    const encrypting = section === "Encrypt";
    const operation = encrypting ? client.encryptFile : client.decryptFile;
    const review = encrypting ? "Review encryption" : "Review decryption";
    let finish!: (result: DownloadResult) => void;
    operation.mockReturnValue(new Promise<DownloadResult>(resolve => { finish = resolve; }));
    if (!encrypting) client.inspectKey.mockResolvedValue({ ok: true,
      keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    const workflow = await screen.findByRole("button", { name: section });
    await user.click(workflow);
    await user.click(screen.getByRole("button", { name: "Batch" }));
    await user.upload(screen.getByLabelText(encrypting ? "Files to encrypt" : "Files to decrypt"),
      new File(["input"], encrypting ? "report.txt" : "report.pqc"));
    await user.upload(screen.getByLabelText(encrypting ? "Recipient public key" : "Private key", { exact: true }),
      new File(["key"], "key.pem"));
    if (!encrypting) await user.type(screen.getByLabelText("Private key password", { exact: true }), "test private password");
    await waitFor(() => expect(screen.getByRole("button", { name: review })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: review }));
    await user.click(workflow);
    expect(screen.getByRole("region", { name: review })).toBeVisible();
    expect(operation).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: `${section} batch` }));
    const signal = operation.mock.calls[0][encrypting ? 3 : 4] as AbortSignal;
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(workflow);
    expect(confirm).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Single" }));
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(signal.aborted).toBe(false);
    expect(screen.getByRole("button", { name: "Cancel batch" })).toBeEnabled();
    confirm.mockReturnValue(true);
    await user.click(screen.getByRole("button", { name: "Single" }));
    expect(signal.aborted).toBe(true);
    await act(async () => finish({ filename: "late.bin", blob: new Blob(["late result"]) }));
    expect(screen.getByRole("button", { name: "Single" })).toHaveAttribute("aria-pressed", "true");
    expect(client.save).not.toHaveBeenCalled();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("cancels an active verification batch only after navigation is confirmed", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    let finish!: (report: FileVerification) => void;
    let signal!: AbortSignal;
    client.verifyFile.mockImplementation((_file, _key, _password, requestSignal: AbortSignal) => {
      signal = requestSignal;
      return new Promise<FileVerification>((resolve) => { finish = resolve; });
    });
    client.inspectKey.mockResolvedValue({ ok: true,
      keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await user.click(screen.getByRole("button", { name: "Batch" }));
    await user.upload(screen.getByLabelText("Files to verify"), new File(["ciphertext"], "report.pqc"));
    await user.upload(screen.getByLabelText("Private key", { exact: true }), new File(["key"], "private.pem"));
    await user.type(screen.getByLabelText("Private key password", { exact: true }), "correct horse battery staple");
    await waitFor(() => expect(screen.getByRole("button", { name: "Review verification" })).toBeEnabled());
    await confirmReview(user, "Verify batch");
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "My keys" }));
    expect(signal.aborted).toBe(false);
    expect(screen.getByRole("heading", { name: "Verify multiple files" })).toBeVisible();
    confirm.mockReturnValue(true);
    await openKeyTool(user, "Inspect key");
    expect(signal.aborted).toBe(true);
    await act(async () => finish({ ok: true, verified: true, kem: READY_HEALTH.kem,
      formatVersion: 4, bytesVerified: 3, publicKeyFingerprint: TEST_PUBLIC_KEY_FINGERPRINT }));
    expect(screen.getByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(client.save).not.toHaveBeenCalled();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("guards a batch verification report until an explicit download is requested", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    client.inspectKey.mockResolvedValue({ ok: true,
      keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await user.click(screen.getByRole("button", { name: "Batch" }));
    await user.upload(screen.getByLabelText("Files to verify"), new File(["ciphertext"], "report.pqc"));
    await user.upload(screen.getByLabelText("Private key", { exact: true }), new File(["key"], "private.pem"));
    await user.type(screen.getByLabelText("Private key password", { exact: true }), "correct horse battery staple");
    await waitFor(() => expect(screen.getByRole("button", { name: "Review verification" })).toBeEnabled());
    await confirmReview(user, "Verify batch");
    await waitFor(() => expect(screen.getByRole("button", { name: "Download verification report" })).toBeEnabled());
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "My keys" }));
    expect(confirm).toHaveBeenCalledWith("Batch verification is running or its report has not been downloaded. Leave and discard this batch?");
    expect(screen.getByRole("heading", { name: "Verify multiple files" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Download verification report" }));
    expect(client.save).toHaveBeenCalledTimes(1);
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
    await openKeyTool(user, "Inspect key");
    expect(screen.getByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("opens a saved job only after health bootstrap and does not replay the operation", async () => {
    const id = "b".repeat(32);
    sessionStorage.setItem(LARGE_FILE_RECOVERY_KEY, id);
    let resolveHealth!: (value: typeof READY_HEALTH) => void;
    client.fetchHealth.mockReturnValue(new Promise<typeof READY_HEALTH>((resolve) => { resolveHealth = resolve; }));
    largeJobs.status.mockResolvedValue({ ...largeSnapshot("decrypt", "complete"), id });
    render(<App />);
    expect(screen.getByText("Loading local engine status.")).toBeVisible();
    expect(largeJobs.status).not.toHaveBeenCalled();
    await act(async () => resolveHealth(LARGE_FILE_HEALTH));
    expect(await screen.findByRole("heading", { name: "Large files" })).toBeVisible();
    expect(await screen.findByRole("button", { name: "Download result" })).toBeEnabled();
    expect(screen.getByLabelText("Operation")).toHaveValue("decrypt");
    expect(screen.getByRole("button", { name: "Decrypt" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByLabelText("Private key password", { exact: true })).toHaveValue("");
    expect(largeJobs.create).not.toHaveBeenCalled();
    expect(largeJobs.upload).not.toHaveBeenCalled();
    expect(largeJobs.start).not.toHaveBeenCalled();
    expect(largeJobs.download).not.toHaveBeenCalled();
  });

  it("keeps an opted-in job across workflow navigation and restores its download", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    await openLargeFile(user, "decrypt");
    const id = "c".repeat(32);
    largeJobs.create.mockResolvedValue({ ...largeSnapshot("decrypt", "awaiting_upload"), id });
    largeJobs.upload.mockResolvedValue({ ...largeSnapshot("decrypt", "ready"), id });
    largeJobs.start.mockResolvedValue({ ...largeSnapshot("decrypt", "complete"), id });
    largeJobs.status.mockResolvedValue({ ...largeSnapshot("decrypt", "complete"), id });
    const recovery = screen.getByRole("checkbox", { name: "Keep this job available after refresh" });
    expect(recovery).not.toBeChecked();
    await user.click(recovery);
    await confirmReview(user, "Decrypt large file");
    await screen.findByRole("button", { name: "Download result" });
    expect(sessionStorage.getItem(LARGE_FILE_RECOVERY_KEY)).toBe(id);
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
    await openKeyTool(user, "Inspect key");
    expect(screen.getByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(confirm).not.toHaveBeenCalled();
    expect(largeJobs.cancel).not.toHaveBeenCalled();
    expect(largeJobs.clear).not.toHaveBeenCalled();
    expect(largeJobs.abandon).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Encrypt" }));
    await user.click(screen.getByRole("button", { name: "Large file" }));
    await screen.findByRole("button", { name: "Download result" });
    expect(screen.getByLabelText("Operation")).toHaveValue("decrypt");
    expect(screen.getByRole("button", { name: "Decrypt" })).toHaveAttribute("aria-current", "page");
    expect(largeJobs.create).toHaveBeenCalledTimes(1);
    expect(largeJobs.start).toHaveBeenCalledTimes(1);
    expect(largeJobs.download).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Clear temporary files" }));
    expect(sessionStorage.getItem(LARGE_FILE_RECOVERY_KEY)).toBeNull();
  });

  it("guards a batch report independently of a recoverable large-file job", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    const id = "d".repeat(32);
    sessionStorage.setItem(LARGE_FILE_RECOVERY_KEY, id);
    largeJobs.status.mockResolvedValue({ ...largeSnapshot("encrypt", "complete"), id });
    client.inspectKey.mockResolvedValue({ ok: true,
      keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    await screen.findByRole("button", { name: "Download result" });
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await user.click(screen.getByRole("button", { name: "Batch" }));
    expect(confirm).not.toHaveBeenCalled();
    expect(sessionStorage.getItem(LARGE_FILE_RECOVERY_KEY)).toBe(id);
    await user.upload(screen.getByLabelText("Files to verify"), new File(["ciphertext"], "report.pqc"));
    await user.upload(screen.getByLabelText("Private key", { exact: true }), new File(["key"], "private.pem"));
    await user.type(screen.getByLabelText("Private key password", { exact: true }), "correct horse battery staple");
    await waitFor(() => expect(screen.getByRole("button", { name: "Review verification" })).toBeEnabled());
    await confirmReview(user, "Verify batch");
    await waitFor(() => expect(screen.getByRole("button", { name: "Download verification report" })).toBeEnabled());
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Large file" }));
    expect(confirm).toHaveBeenCalledWith("Batch verification is running or its report has not been downloaded. Leave and discard this batch?");
    expect(screen.getByRole("heading", { name: "Verify multiple files" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Download verification report" }));
    await user.click(screen.getByRole("button", { name: "Large file" }));
    expect(await screen.findByRole("button", { name: "Download result" })).toBeEnabled();
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(largeJobs.create).not.toHaveBeenCalled();
    expect(largeJobs.clear).not.toHaveBeenCalled();
    expect(largeJobs.cancel).not.toHaveBeenCalled();
    expect(sessionStorage.getItem(LARGE_FILE_RECOVERY_KEY)).toBe(id);
  });

  it("guards an active large-file upload and abandons it only after confirmed navigation", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    await openLargeFile(user, "encrypt");
    let resolveUpload!: (value: LargeFileJob) => void;
    largeJobs.upload.mockReturnValue(new Promise<LargeFileJob>((resolve) => { resolveUpload = resolve; }));
    await confirmReview(user, "Encrypt large file");
    await waitFor(() => expect(largeJobs.upload).toHaveBeenCalledTimes(1));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "My keys" }));
    expect(confirm).toHaveBeenCalledWith("A large-file operation or temporary result is still available. Leave and request cleanup? Interrupted cleanup will finish when the job expires.");
    expect(screen.getByRole("heading", { name: "Large files" })).toBeVisible();
    expect(largeJobs.cancel).not.toHaveBeenCalled();
    expect(largeJobs.abandon).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    await openKeyTool(user, "Inspect key");
    expect(screen.getByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(largeJobs.abandon).toHaveBeenCalledWith("large-job");
    expect(largeJobs.cancel).not.toHaveBeenCalled();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
    await act(async () => resolveUpload(largeSnapshot("encrypt", "ready")));
    expect(largeJobs.start).not.toHaveBeenCalled();
  });

  it("guards large decrypted output after download and failed cleanup until removal is confirmed", async () => {
    const user = userEvent.setup();
    await openLargeFile(user, "decrypt");
    await confirmReview(user, "Decrypt large file");
    const download = await screen.findByRole("button", { name: "Download result" });
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(download);
    expect(largeJobs.download).toHaveBeenCalledWith("large-job");
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    largeJobs.clear.mockRejectedValueOnce(new ApiError(409, "download_busy", "Wait for the download to finish, then clear the temporary files."));
    await user.click(screen.getByRole("button", { name: "Clear temporary files" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Wait for the download to finish");
    expect(screen.getByRole("button", { name: "Download result" })).toBeVisible();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Clear temporary files" }));
    expect(screen.queryByRole("button", { name: "Download result" })).not.toBeInTheDocument();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("opens the file verification and public-key recovery workflows", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(screen.getByRole("heading", { name: "Inspect and verify a file" })).toBeVisible();
    await openKeyTool(user, "Recover public key");
    expect(screen.getByRole("heading", { name: "Recover public key" })).toBeVisible();
  });

  it("guards retained plaintext even after download until the batch is cleared", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    client.inspectKey.mockResolvedValue({ ok: true, keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await user.click(screen.getByRole("button", { name: "Decrypt" }));
    await user.click(screen.getByRole("button", { name: "Batch" }));
    await user.upload(screen.getByLabelText("Files to decrypt"), new File(["ciphertext"], "report.txt.pqc"));
    await user.upload(screen.getByLabelText("Private key", { exact: true }), new File(["encrypted key"], "private.pem"));
    await user.type(screen.getByLabelText("Private key password", { exact: true }), "correct horse battery staple");
    await waitFor(() => expect(screen.getByRole("button", { name: "Review decryption" })).toBeEnabled());
    await confirmReview(user, "Decrypt batch");
    await user.click(await screen.findByRole("button", { name: "Download report.txt" }));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Encrypt" }));
    expect(confirm).toHaveBeenCalledWith("Batch decryption is running or decrypted files are still in this tab. Leave and discard this batch?");
    expect(screen.getByRole("heading", { name: "Decrypt multiple files" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Clear batch" }));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("guards an updated private key and releases it after confirmed navigation", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    client.inspectKey.mockResolvedValue({ ok: true, keyInfo: { kem: READY_HEALTH.kem, key_type: "private", private_key_encrypted: true }, display: {} });
    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await openKeyTool(user, "Change password");
    await user.upload(screen.getByLabelText("Private key", { exact: true }), new File(["encrypted key"], "private.pem"));
    await user.type(screen.getByLabelText("Current password", { exact: true }), "correct horse battery staple");
    await user.type(screen.getByLabelText("New password", { exact: true }), "a new strong passphrase for key");
    await user.type(screen.getByLabelText("Confirm new password", { exact: true }), "a new strong passphrase for key");
    await user.click(screen.getByRole("button", { name: "Change key password" }));
    await screen.findByRole("button", { name: "Download updated private key" });
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "My keys" }));
    expect(confirm).toHaveBeenCalledWith("The updated private key is still available. Leave this workflow and clear it?");
    confirm.mockReturnValue(true);
    await openKeyTool(user, "Inspect key");
    expect(await screen.findByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("protects undownloaded batch results when navigating or closing the page", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<App />);
    await openBatchResults(user);

    const beforeLeave = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(beforeLeave)).toBe(false);
    await user.click(screen.getByRole("button", { name: "My keys" }));
    expect(confirm).toHaveBeenCalledWith("Batch encryption is running or encrypted files are waiting to be downloaded. Leave and discard this batch?");
    expect(screen.getByRole("heading", { name: "Encrypt multiple files" })).toBeVisible();

    confirm.mockReturnValue(true);
    await openKeyTool(user, "Inspect key");
    expect(await screen.findByRole("heading", { name: "Inspect a key" })).toBeVisible();
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
  });

  it("allows navigation after every batch download has been started", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm");
    render(<App />);
    await openBatchResults(user);
    await user.click(screen.getByRole("button", { name: "Download alpha.txt.pqc" }));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Download beta.txt.pqc" }));
    expect(window.dispatchEvent(new Event("beforeunload", { cancelable: true }))).toBe(true);
    await user.click(screen.getByRole("button", { name: "Single" }));
    expect(await screen.findByRole("heading", { name: "Encrypt a file" })).toBeVisible();
    expect(confirm).not.toHaveBeenCalled();
    expect(client.save).toHaveBeenCalledTimes(2);
    expect(client.encryptFile).toHaveBeenCalledTimes(2);
  });

  it("starts on file encryption and switches to key inspection", async () => {
    const user = userEvent.setup();

    render(<App />);

    expect(await screen.findByRole("heading", { name: "Encrypt a file" })).toBeVisible();
    await openKeyTool(user, "Inspect key");

    expect(await screen.findByRole("heading", { name: "Inspect a key" })).toBeVisible();
  });

  it("coalesces the initial health request in StrictMode while workflows stay unmounted", async () => {
    let resolveHealth: (health: typeof READY_HEALTH) => void = () => undefined;
    const pendingHealth = new Promise<typeof READY_HEALTH>((resolve) => {
      resolveHealth = resolve;
    });
    client.fetchHealth.mockReturnValue(pendingHealth);

    render(
      <StrictMode>
        <App />
      </StrictMode>
    );

    expect(client.fetchHealth).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("status")).toHaveTextContent("Loading local engine status.");
    expect(screen.queryByRole("heading", { name: "Encrypt a file" })).not.toBeInTheDocument();

    resolveHealth(READY_HEALTH);

    expect(await screen.findByRole("heading", { name: "Encrypt a file" })).toBeVisible();
  });

  it("retries a failed health request with a fresh request and safe recovery", async () => {
    client.fetchHealth.mockRejectedValueOnce(new Error("raw backend connection details"));
    client.fetchHealth.mockResolvedValueOnce(READY_HEALTH);
    const user = userEvent.setup();

    render(<App />);

    expect(
      await screen.findByText("The local engine status could not be loaded. Restart the app and try again.")
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Retry" })).toBeEnabled();
    expect(screen.queryByText("raw backend connection details")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry" }));

    expect(client.fetchHealth).toHaveBeenCalledTimes(2);
    expect(await screen.findByRole("heading", { name: "Encrypt a file" })).toBeVisible();
  });

  it("cancels page leave only while generated keys remain", async () => {
    const user = userEvent.setup();

    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    const initialEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(initialEvent)).toBe(true);
    expect(initialEvent.defaultPrevented).toBe(false);

    await openGeneratedKeys(user);
    const activeEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(activeEvent)).toBe(false);
    expect(activeEvent.defaultPrevented).toBe(true);

    await user.click(screen.getByRole("button", { name: "Clear generated keys" }));
    const clearedEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(clearedEvent)).toBe(true);
    expect(clearedEvent.defaultPrevented).toBe(false);
  });

  it("allows page leave while key generation is pending or failed", async () => {
    let rejectGeneration: (reason?: unknown) => void = () => undefined;
    client.generateKeys.mockReturnValue(
      new Promise((_resolve, reject) => {
        rejectGeneration = reject;
      })
    );
    const user = userEvent.setup();

    render(<App />);
    await screen.findByRole("heading", { name: "Encrypt a file" });
    await openKeyTool(user, "Generate keys");
    await screen.findByRole("heading", { name: "Generate keys" });
    await user.type(screen.getByLabelText("Private key password"), "correct horse battery staple");
    await user.type(screen.getByLabelText("Confirm private key password"), "correct horse battery staple");
    await user.click(screen.getByRole("button", { name: "Generate key pair" }));
    expect(await screen.findByRole("button", { name: "Generating key pair" })).toBeDisabled();

    const pendingEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(pendingEvent)).toBe(true);
    expect(pendingEvent.defaultPrevented).toBe(false);

    await act(async () => {
      rejectGeneration(new Error("raw backend generation details"));
    });
    expect(
      await screen.findByText("Could not generate keys. Check the password requirements and try again.")
    ).toBeVisible();

    const failedEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(failedEvent)).toBe(true);
    expect(failedEvent.defaultPrevented).toBe(false);
  });

  it("restores page leave when the app unmounts", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);

    await openGeneratedKeys(user);
    const activeEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(activeEvent)).toBe(false);

    unmount();

    const unmountedEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(unmountedEvent)).toBe(true);
    expect(unmountedEvent.defaultPrevented).toBe(false);
  });

  it("keeps generated keys active when leaving is cancelled", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);

    render(<App />);
    await openGeneratedKeys(user);
    await user.click(screen.getByRole("button", { name: "My keys" }));

    expect(confirm).toHaveBeenCalledWith("Generated keys are still available. Leave this workflow and clear them?");
    expect(screen.getByRole("heading", { name: "Generate keys" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Download public key" })).toBeVisible();
  });

  it("clears generated-key state before leaving after confirmation", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);

    render(<App />);
    await openGeneratedKeys(user);
    await openKeyTool(user, "Inspect key");

    expect(confirm).toHaveBeenCalledWith("Generated keys are still available. Leave this workflow and clear them?");
    expect(await screen.findByRole("heading", { name: "Inspect a key" })).toBeVisible();

    const navigatedEvent = new Event("beforeunload", { cancelable: true });
    expect(window.dispatchEvent(navigatedEvent)).toBe(true);
    expect(navigatedEvent.defaultPrevented).toBe(false);

    await openKeyTool(user, "Generate keys");
    await screen.findByRole("heading", { name: "Generate keys" });
    await user.click(screen.getByRole("button", { name: "Encrypt" }));

    await waitFor(() => expect(screen.getByRole("heading", { name: "Encrypt a file" })).toBeVisible());
    expect(confirm).toHaveBeenCalledTimes(1);
  });
});
