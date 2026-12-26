import {
  MAX_RECIPIENTS, MULTI_RECIPIENT_FORMAT_VERSION,
  type ChangedPrivateKey, type DownloadResult, type EncryptedFileInspection, type EncryptionKeys, type FileVerification,
  type GeneratedKeys, type Health, type KeyInspectResult, type RecoveredPublicKey
} from "./contracts";

type ApiErrorPayload = {
  ok: false;
  error_code: string;
  message: string;
};

let healthLoaded = false;
let healthRequest: Promise<Health> | null = null;

export class ApiError extends Error {
  code: string;
  status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function recipientLimit(health: Health): number {
  const max = health?.maxRecipients;
  return health?.supportsRecipientFingerprint === true && health.multiRecipientFormatVersion === MULTI_RECIPIENT_FORMAT_VERSION &&
    typeof max === "number" && Number.isSafeInteger(max) && max > 1 ? Math.min(max, MAX_RECIPIENTS) : 1;
}

export function assertRecipientFingerprintSupport(health: Health, count: number): void {
  if (health?.supportsRecipientFingerprint !== true) {
    throw new ApiError(409, "recipient_fingerprint_unsupported",
      "Restart an updated local service to enforce the expected recipient fingerprint.");
  }
  if (count > recipientLimit(health)) {
    throw new ApiError(409, "multi_recipient_unsupported", "The local service cannot encrypt for this many recipients. Check the service version.");
  }
}

// Return the number of fingerprints that must be enforced, including on a session retry.
export function appendKeyFields(form: FormData, name: "public_key" | "key", key: EncryptionKeys, expected?: string): number {
  if ("recipients" in key) {
    if (expected !== undefined || key.recipients.length < 2 || key.recipients.length > MAX_RECIPIENTS) {
      throw new ApiError(400, "invalid_recipients", "Check the recipient keys and their fingerprints.");
    }
    // Keep the entire key list ahead of the ordered pins so a truncated upload cannot form a smaller valid group.
    for (const recipient of key.recipients) form.append("recipient_key", recipient.file);
    for (const recipient of key.recipients) form.append("expected_recipient_fingerprint", recipient.fingerprint);
    return key.recipients.length;
  }
  form.append(name, key);
  if (expected !== undefined) form.append("expected_recipient_fingerprint", expected);
  return expected === undefined ? 0 : 1;
}

async function rejectedApiToken(response: Response): Promise<boolean> {
  if (response.status !== 403) return false;
  try {
    const payload = (await response.clone().json()) as Partial<ApiErrorPayload>;
    return payload.error_code === "missing_api_token";
  } catch {
    return false;
  }
}

async function ensureHealth(): Promise<void> {
  // The first health fetch sets the per-process HttpOnly auth cookie; the browser
  // attaches it to same-origin state-changing requests automatically.
  if (!healthLoaded) {
    await fetchHealth();
    healthLoaded = true;
  }
}

async function fetchStateChanging(input: RequestInfo | URL, init: RequestInit, fingerprintCount = 0): Promise<Response> {
  if (fingerprintCount) {
    init.signal?.throwIfAborted();
    const health = await fetchHealth();
    init.signal?.throwIfAborted();
    assertRecipientFingerprintSupport(health, fingerprintCount);
    healthLoaded = true;
  } else await ensureHealth();
  let response = await fetch(input, init);
  if (await rejectedApiToken(response)) {
    // The per-process token rotates on server restart; renew the auth cookie and retry once.
    if (fingerprintCount) init.signal?.throwIfAborted();
    const health = await fetchHealth();
    if (fingerprintCount) {
      init.signal?.throwIfAborted();
      assertRecipientFingerprintSupport(health, fingerprintCount);
    }
    response = await fetch(input, init);
  }
  return response;
}

function filenameFromDisposition(disposition: string | null, fallback: string): string {
  if (!disposition) return fallback;
  const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) return decodeURIComponent(utf8Match[1].replace(/"/g, ""));
  const asciiMatch = disposition.match(/filename="([^"]+)"/i);
  if (asciiMatch?.[1]) return asciiMatch[1];
  return fallback;
}

async function parseError(response: Response): Promise<never> {
  try {
    const payload = (await response.json()) as ApiErrorPayload;
    throw new ApiError(response.status, payload.error_code || "api_error", payload.message || "Request failed.");
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(response.status, "api_error", "Request failed.");
  }
}

export async function fetchHealth(): Promise<Health> {
  if (!healthRequest) {
    healthRequest = fetch("/api/health")
      .then(async (response) => {
        if (!response.ok) await parseError(response);
        return (await response.json()) as Health;
      })
      .finally(() => {
        healthRequest = null;
      });
  }
  return healthRequest;
}

export async function inspectKey(file: File, signal?: AbortSignal): Promise<KeyInspectResult> {
  const form = new FormData();
  form.append("key", file);
  const response = await fetchStateChanging("/api/keys/inspect", {
    method: "POST",
    body: form,
    signal
  });
  if (!response.ok) await parseError(response);
  return (await response.json()) as KeyInspectResult;
}

export async function generateKeys(password: string, signal?: AbortSignal): Promise<GeneratedKeys> {
  const form = new FormData();
  form.append("password", password);
  const response = await fetchStateChanging("/api/keys/generate", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return (await response.json()) as GeneratedKeys;
}

export async function changeKeyPassword(
  privateKey: File,
  currentPassword: string,
  newPassword: string,
  signal?: AbortSignal
): Promise<ChangedPrivateKey> {
  const form = new FormData();
  form.append("private_key", privateKey);
  form.append("current_password", currentPassword);
  form.append("new_password", newPassword);
  const response = await fetchStateChanging("/api/keys/change-password", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return (await response.json()) as ChangedPrivateKey;
}

export async function recoverPublicKey(
  privateKey: File,
  password: string,
  publicKey: File | null,
  signal?: AbortSignal
): Promise<RecoveredPublicKey> {
  const form = new FormData();
  form.append("private_key", privateKey);
  form.append("password", password);
  if (publicKey) form.append("public_key", publicKey);
  const response = await fetchStateChanging("/api/keys/recover-public", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return (await response.json()) as RecoveredPublicKey;
}

export async function inspectEncryptedFile(file: File, signal?: AbortSignal): Promise<EncryptedFileInspection> {
  const form = new FormData();
  form.append("file", file);
  const response = await fetchStateChanging("/api/files/inspect", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return (await response.json()) as EncryptedFileInspection;
}

export async function verifyFile(
  file: File,
  privateKey: File,
  password: string,
  signal?: AbortSignal
): Promise<FileVerification> {
  const form = new FormData();
  form.append("file", file);
  form.append("private_key", privateKey);
  form.append("password", password);
  const response = await fetchStateChanging("/api/files/verify", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return (await response.json()) as FileVerification;
}

export async function encryptFile(
  file: File,
  publicKey: EncryptionKeys,
  outputFilename: string,
  signal?: AbortSignal,
  expectedRecipientFingerprint?: string
): Promise<DownloadResult> {
  const form = new FormData();
  form.append("file", file);
  const fingerprintCount = appendKeyFields(form, "public_key", publicKey, expectedRecipientFingerprint);
  form.append("output_filename", outputFilename);
  const response = await fetchStateChanging("/api/files/encrypt", { method: "POST", body: form, signal }, fingerprintCount);
  if (!response.ok) await parseError(response);
  return {
    blob: await response.blob(),
    filename: filenameFromDisposition(response.headers.get("Content-Disposition"), outputFilename)
  };
}

export async function decryptFile(
  file: File,
  privateKey: File,
  password: string,
  outputFilename: string,
  signal?: AbortSignal
): Promise<DownloadResult> {
  const form = new FormData();
  form.append("file", file);
  form.append("private_key", privateKey);
  form.append("password", password);
  form.append("output_filename", outputFilename);
  const response = await fetchStateChanging("/api/files/decrypt", { method: "POST", body: form, signal });
  if (!response.ok) await parseError(response);
  return {
    blob: await response.blob(),
    filename: filenameFromDisposition(response.headers.get("Content-Disposition"), outputFilename)
  };
}
