import { ApiError, appendKeyFields, assertRecipientFingerprintSupport, fetchHealth } from "./client";
import type { EncryptionKeys, FileVerification, Health } from "./contracts";

export type LargeFileMode = "encrypt" | "decrypt" | "verify";
export type LargeFileState = "awaiting_upload" | "uploading" | "ready" | "running" | "cancelling" | "complete" | "failed" | "cancelled";
export type LargeFileJob = {
  id: string;
  mode: LargeFileMode;
  state: LargeFileState;
  phase: string;
  processedBytes: number;
  totalBytes: number;
  expiresAt: string;
  result?: { filename: string; bytes: number };
  verification?: FileVerification;
  error?: { code: string; message: string };
};
export type LargeFileOperations = {
  create: (mode: LargeFileMode, file: File, signal: AbortSignal) => Promise<LargeFileJob>;
  upload: (id: string, file: File, progress: (loaded: number, total: number) => void, signal: AbortSignal) => Promise<LargeFileJob>;
  start: (id: string, key: EncryptionKeys, password: string, signal: AbortSignal, expectedRecipientFingerprint?: string) => Promise<LargeFileJob>;
  status: (id: string, signal?: AbortSignal) => Promise<LargeFileJob>;
  cancel: (id: string, signal?: AbortSignal) => Promise<LargeFileJob>;
  clear: (id: string, signal?: AbortSignal) => Promise<{ ok: true }>;
  abandon: (id: string, signal?: AbortSignal) => Promise<{ ok: true }>;
  download: (id: string) => void;
};

const states = new Set<LargeFileState>(["awaiting_upload", "uploading", "ready", "running", "cancelling", "complete", "failed", "cancelled"]);
const modes = new Set<LargeFileMode>(["encrypt", "decrypt", "verify"]);
export const LEAVING_WORKFLOW = Symbol("leaving large-file workflow");

function jobPayload(payload: { job?: LargeFileJob; ok?: boolean }): LargeFileJob {
  const job = payload?.job;
  if (!payload?.ok || !job || typeof job.id !== "string" || !job.id || !modes.has(job.mode) || !states.has(job.state) ||
      typeof job.phase !== "string" || !Number.isSafeInteger(job.processedBytes) || job.processedBytes < 0 ||
      !Number.isSafeInteger(job.totalBytes) || job.totalBytes < 0 || job.processedBytes > job.totalBytes ||
      typeof job.expiresAt !== "string" || !Number.isFinite(Date.parse(job.expiresAt))) {
    throw new ApiError(502, "invalid_job", "The local service returned an invalid job status.");
  }
  return job;
}

async function parseResponse(response: Response): Promise<unknown> {
  let payload: { error_code?: string; message?: string };
  try { payload = await response.json(); }
  catch { throw new ApiError(response.status || 502, "api_error", "The local service returned an invalid response."); }
  if (!response.ok) throw new ApiError(response.status, payload.error_code || "api_error", payload.message || "Request failed.");
  return payload;
}

function jobUrl(id: string, action: string): string {
  return `/api/jobs/${encodeURIComponent(id)}/${action}`;
}

// Other operations may share the same health request. Cancel only this caller's wait.
function waitForHealth(signal?: AbortSignal): Promise<Health> {
  if (!signal) return fetchHealth();
  return new Promise((resolve, reject) => {
    const abort = () => reject(new DOMException("Aborted", "AbortError"));
    if (signal.aborted) return abort();
    signal.addEventListener("abort", abort, { once: true });
    fetchHealth().then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}

async function postJob(id: string, action: string, signal?: AbortSignal): Promise<LargeFileJob> {
  const response = await fetch(jobUrl(id, action), {
    method: "POST", credentials: "same-origin", signal, ...(action === "cancel" ? { keepalive: true } : {})
  });
  return jobPayload(await parseResponse(response) as { job: LargeFileJob; ok: boolean });
}

async function postCleanup(id: string, action: "clear" | "abandon", signal?: AbortSignal): Promise<{ ok: true }> {
  const response = await fetch(jobUrl(id, action), { method: "POST", credentials: "same-origin", signal, keepalive: true });
  const payload = await parseResponse(response);
  if (!payload || typeof payload !== "object" || !("ok" in payload) || payload.ok !== true) {
    throw new ApiError(502, "invalid_cleanup", "The local service did not confirm cleanup.");
  }
  return { ok: true };
}

export const largeFileOperations: LargeFileOperations = {
  async create(mode, file, signal) {
    // Establish the HttpOnly cookie before admission. Sensitive requests are never replayed.
    await waitForHealth(signal);
    if (signal.aborted) throw new DOMException("Aborted", "AbortError");
    const form = new FormData();
    form.append("mode", mode);
    form.append("filename", file.name);
    form.append("size", String(file.size));
    // On navigation, briefly allow an already sent reservation to return its ID
    // for cleanup. Explicit cancellation still stops the request immediately.
    const request = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const abort = () => {
      if (signal.reason === LEAVING_WORKFLOW) timer = setTimeout(() => request.abort(), 5000);
      else request.abort();
    };
    signal.addEventListener("abort", abort, { once: true });
    try {
      const response = await fetch("/api/jobs", { method: "POST", body: form, credentials: "same-origin", signal: request.signal });
      return jobPayload(await parseResponse(response) as { job: LargeFileJob; ok: boolean });
    } finally {
      signal.removeEventListener("abort", abort);
      clearTimeout(timer);
    }
  },
  upload(id, file, progress, signal) {
    return new Promise((resolve, reject) => {
      if (signal.aborted) { reject(new DOMException("Aborted", "AbortError")); return; }
      const xhr = new XMLHttpRequest();
      const abort = () => xhr.abort();
      const finish = () => { signal.removeEventListener("abort", abort); };
      xhr.open("PUT", jobUrl(id, "upload"));
      xhr.withCredentials = true;
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) progress(Math.min(event.loaded, file.size), file.size);
      };
      xhr.onload = () => {
        finish();
        try {
          const payload = JSON.parse(xhr.responseText);
          if (xhr.status < 200 || xhr.status >= 300) throw new ApiError(xhr.status, payload.error_code || "api_error", payload.message || "Upload failed.");
          resolve(jobPayload(payload));
        } catch (error) {
          reject(error instanceof ApiError ? error : new ApiError(xhr.status || 502, "api_error", "The local service returned an invalid upload response."));
        }
      };
      xhr.onerror = () => { finish(); reject(new TypeError("Upload connection failed")); };
      xhr.onabort = () => { finish(); reject(new DOMException("Aborted", "AbortError")); };
      signal.addEventListener("abort", abort, { once: true });
      try { xhr.send(file); } catch (error) { finish(); reject(error); }
    });
  },
  async start(id, key, password, signal, expectedRecipientFingerprint) {
    signal.throwIfAborted();
    const form = new FormData();
    const fingerprintCount = appendKeyFields(form, "key", key, expectedRecipientFingerprint);
    if (fingerprintCount) {
      const health = await waitForHealth(signal);
      signal.throwIfAborted();
      assertRecipientFingerprintSupport(health, fingerprintCount);
    }
    form.append("password", password);
    const response = await fetch(jobUrl(id, "start"), { method: "POST", body: form, credentials: "same-origin", signal });
    return jobPayload(await parseResponse(response) as { job: LargeFileJob; ok: boolean });
  },
  async status(id, signal) {
    signal?.throwIfAborted();
    try {
      return await postJob(id, "status", signal);
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 403 || error.code !== "missing_api_token") throw error;
      // Status is read-only. Renew a restarted service's session without replaying
      // reservation, upload, start, cancellation, or cleanup requests.
      await waitForHealth(signal);
      signal?.throwIfAborted();
      return postJob(id, "status", signal);
    }
  },
  cancel: (id, signal) => postJob(id, "cancel", signal),
  clear: (id, signal) => postCleanup(id, "clear", signal),
  abandon: (id, signal) => postCleanup(id, "abandon", signal),
  download(id) {
    const form = document.createElement("form");
    form.method = "POST";
    form.action = jobUrl(id, "download");
    form.target = "_blank";
    form.rel = "noopener";
    form.hidden = true;
    document.body.appendChild(form);
    try { form.submit(); } finally { form.remove(); }
  }
};
