import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fetchHealth } from "./client";
import { LEAVING_WORKFLOW, largeFileOperations, type LargeFileJob } from "./largeFiles";
import { READY_HEALTH } from "../test/fixtures";

vi.mock("./client", async (actual) => ({ ...await actual<typeof import("./client")>(), fetchHealth: vi.fn() }));
const job: LargeFileJob = { id: "opaque-id", mode: "encrypt", state: "awaiting_upload", phase: "upload", processedBytes: 0, totalBytes: 3, expiresAt: "2099-01-01T00:00:00Z" };
const json = (payload: unknown, status = 200) => new Response(JSON.stringify(payload), { status });

class UploadRequest {
  static last: UploadRequest;
  constructor() { UploadRequest.last = this; }
  status = 200;
  responseText = JSON.stringify({ ok: true, job: { ...job, state: "ready" } });
  withCredentials = false;
  upload: { onprogress: ((event: { loaded: number; total: number; lengthComputable: boolean }) => void) | null } = { onprogress: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  open = vi.fn();
  setRequestHeader = vi.fn();
  send = vi.fn();
  abort = vi.fn(() => this.onabort?.());
}

beforeEach(() => { vi.mocked(fetchHealth).mockResolvedValue(READY_HEALTH); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("large file client", () => {
  it("does not fetch health or send job requests when already cancelled", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    controller.abort();
    const file = new File(["abc"], "a");
    const cancelled = { name: "AbortError" };
    await expect(largeFileOperations.create("encrypt", file, controller.signal)).rejects.toMatchObject(cancelled);
    await expect(largeFileOperations.start(job.id, file, "", controller.signal)).rejects.toMatchObject(cancelled);
    await expect(largeFileOperations.status(job.id, controller.signal)).rejects.toMatchObject(cancelled);
    expect(fetchHealth).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("cancels a reservation immediately while another caller continues waiting for the same health check", async () => {
    let resolveHealth!: (health: typeof READY_HEALTH) => void;
    vi.mocked(fetchHealth).mockReturnValue(new Promise(resolve => { resolveHealth = resolve; }));
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    const first = largeFileOperations.create("encrypt", new File(["abc"], "first"), controller.signal);
    const second = largeFileOperations.create("encrypt", new File(["abc"], "second"), new AbortController().signal);
    controller.abort();
    await expect(first).rejects.toMatchObject({ name: "AbortError" });
    expect(fetch).not.toHaveBeenCalled();
    resolveHealth(READY_HEALTH);
    await expect(second).resolves.toEqual(job);
    expect(fetch).toHaveBeenCalledOnce();
    expect(fetch.mock.calls[0][1].body.get("filename")).toBe("second");
  });

  it("requires a fresh multi-recipient capability and submits each key with its own fingerprint", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    const recipients = ["a", "b"].map(name => ({
      file: new File(["PEM"], `${name}.pem`), fingerprint: `QE1-SHA3-256:${name.repeat(64)}`
    }));
    const signal = new AbortController().signal;
    await expect(largeFileOperations.start(job.id, { recipients }, "", signal)).rejects.toMatchObject({ code: "multi_recipient_unsupported" });
    expect(fetch).not.toHaveBeenCalled();
    vi.mocked(fetchHealth).mockResolvedValue({ ...READY_HEALTH, maxRecipients: 16, multiRecipientFormatVersion: 5 });
    await largeFileOperations.start(job.id, { recipients }, "", signal);
    const form: FormData = fetch.mock.calls[0][1].body;
    expect(form.has("key")).toBe(false);
    expect(form.getAll("recipient_key")).toEqual(recipients.map(recipient => recipient.file));
    expect(form.getAll("expected_recipient_fingerprint")).toEqual(recipients.map(recipient => recipient.fingerprint));
  });

  it("renews an expired local session only for read-only status", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json({ error_code: "missing_api_token", message: "Expired session" }, 403))
      .mockResolvedValueOnce(json({ error_code: "job_expired", message: "The old job is gone" }, 410));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id)).rejects.toMatchObject({ status: 410, code: "job_expired" });
    expect(fetchHealth).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls.map(([url]) => url)).toEqual(["/api/jobs/opaque-id/status", "/api/jobs/opaque-id/status"]);
  });

  it("does not retry status when the Origin is rejected", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ error_code: "forbidden_origin", message: "Forbidden" }, 403));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id)).rejects.toMatchObject({ code: "forbidden_origin" });
    expect(fetchHealth).not.toHaveBeenCalled();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("bounds status session renewal to one attempt", async () => {
    const fetch = vi.fn().mockImplementation(() => Promise.resolve(json({ error_code: "missing_api_token", message: "No session" }, 403)));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id)).rejects.toMatchObject({ code: "missing_api_token" });
    expect(fetchHealth).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("does not retry status if it was cancelled during session renewal", async () => {
    const controller = new AbortController();
    vi.mocked(fetchHealth).mockImplementationOnce(async () => { controller.abort(); return READY_HEALTH; });
    const fetch = vi.fn().mockResolvedValue(json({ error_code: "missing_api_token", message: "No session" }, 403));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id, controller.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("stops waiting for stalled session renewal when status is cancelled", async () => {
    const controller = new AbortController();
    vi.mocked(fetchHealth).mockImplementationOnce(() => {
      controller.abort();
      return new Promise(() => {});
    });
    const fetch = vi.fn().mockResolvedValue(json({ error_code: "missing_api_token" }, 403));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id, controller.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(fetch).toHaveBeenCalledOnce();
  });

  it.each([undefined, false])("refuses protected start when the refreshed service does not enforce fingerprints (%s)", async (supportsRecipientFingerprint) => {
    vi.mocked(fetchHealth).mockResolvedValue({ ...READY_HEALTH, supportsRecipientFingerprint });
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.start(job.id, new File(["PEM"], "public.pem"), "", new AbortController().signal, `QE1-SHA3-256:${"a".repeat(64)}`))
      .rejects.toMatchObject({ status: 409, code: "recipient_fingerprint_unsupported", message: "Restart an updated local service to enforce the expected recipient fingerprint." });
    expect(fetchHealth).toHaveBeenCalledTimes(1);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("does not start after cancellation during the fresh support check", async () => {
    let resolveHealth!: (health: typeof READY_HEALTH) => void;
    vi.mocked(fetchHealth).mockReturnValue(new Promise((resolve) => { resolveHealth = resolve; }));
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    const pending = largeFileOperations.start(job.id, new File(["PEM"], "public.pem"), "", controller.signal, `QE1-SHA3-256:${"a".repeat(64)}`);
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    resolveHealth(READY_HEALTH);
    await Promise.resolve();
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([undefined, `QE1-SHA3-256:${"a".repeat(64)}`, ""])("sends a supplied recipient expectation only with start (%s)", async (expected) => {
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    await largeFileOperations.start(job.id, new File(["PEM"], "public.pem"), "", new AbortController().signal, expected);
    const [url, request] = fetch.mock.calls[0];
    expect(url).toBe("/api/jobs/opaque-id/start");
    expect(request.body.get("expected_recipient_fingerprint")).toBe(expected ?? null);
    expect(request.body.get("password")).toBe("");
  });

  it("does not replay a rejected recipient check at start", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ error_code: "recipient_fingerprint_mismatch", message: "Check the expected fingerprint." }, 400));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.start(job.id, new File(["PEM"], "public.pem"), "", new AbortController().signal, `QE1-SHA3-256:${"a".repeat(64)}`))
      .rejects.toMatchObject({ status: 400, code: "recipient_fingerprint_mismatch" });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("bootstraps the cookie and reserves using metadata only", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ ok: true, job }));
    vi.stubGlobal("fetch", fetch);
    const file = new File(["abc"], "report.bin");
    const signal = new AbortController().signal;
    expect(await largeFileOperations.create("encrypt", file, signal)).toEqual(job);
    expect(fetchHealth).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe("/api/jobs");
    expect(init).toMatchObject({ method: "POST", credentials: "same-origin", signal: expect.any(AbortSignal) });
    expect([...init.body.entries()]).toEqual([["mode", "encrypt"], ["filename", "report.bin"], ["size", "3"]]);
  });

  it("does not reserve after leaving during the health check", async () => {
    const controller = new AbortController();
    vi.mocked(fetchHealth).mockImplementationOnce(async () => { controller.abort(LEAVING_WORKFLOW); return READY_HEALTH; });
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.create("encrypt", new File(["abc"], "a"), controller.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each(["leave", "cancel"])("bounds an outstanding reservation on %s", async (action) => {
    vi.useFakeTimers();
    const controller = new AbortController();
    const fetch = vi.fn((_url: string, init: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init.signal!.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
    }));
    vi.stubGlobal("fetch", fetch);
    const pending = largeFileOperations.create("encrypt", new File(["abc"], "a"), controller.signal);
    const stopped = expect(pending).rejects.toMatchObject({ name: "AbortError" });
    await vi.advanceTimersByTimeAsync(0);
    controller.abort(action === "leave" ? LEAVING_WORKFLOW : undefined);
    expect(fetch.mock.calls[0][1].signal?.aborted).toBe(action === "cancel");
    await vi.advanceTimersByTimeAsync(5000);
    await stopped;
    expect(fetch).toHaveBeenCalledOnce();
  });

  it.each([403, 429, 500])("never replays a rejected reservation (%s)", async (status) => {
    const fetch = vi.fn().mockResolvedValue(json({ ok: false, error_code: "server_busy", message: "Service busy." }, status));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.create("encrypt", new File(["a"], "a"), new AbortController().signal)).rejects.toMatchObject({ status });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("uploads raw file bytes with progress and abort support", async () => {
    vi.stubGlobal("XMLHttpRequest", UploadRequest);
    const file = new File(["abc"], "report.bin");
    const progress = vi.fn();
    const controller = new AbortController();
    const pending = largeFileOperations.upload("opaque/id", file, progress, controller.signal);
    const xhr = UploadRequest.last;
    expect(xhr.open).toHaveBeenCalledWith("PUT", "/api/jobs/opaque%2Fid/upload");
    expect(xhr.withCredentials).toBe(true);
    expect(xhr.setRequestHeader).toHaveBeenCalledWith("Content-Type", "application/octet-stream");
    expect(xhr.send).toHaveBeenCalledWith(file);
    xhr.upload.onprogress?.({ loaded: 2, total: 3, lengthComputable: true });
    expect(progress).toHaveBeenCalledWith(2, 3);
    xhr.onload?.();
    await expect(pending).resolves.toMatchObject({ state: "ready" });
    controller.abort();
    expect(xhr.abort).not.toHaveBeenCalled();
  });

  it("stops the upload on abort without retrying", async () => {
    vi.stubGlobal("XMLHttpRequest", UploadRequest);
    const controller = new AbortController();
    const pending = largeFileOperations.upload(job.id, new File(["abc"], "f"), vi.fn(), controller.signal);
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(UploadRequest.last.send).toHaveBeenCalledTimes(1);
  });

  it("sends credentials only to start and protects status and cleanup with POST", async () => {
    const fetch = vi.fn().mockImplementation(() => Promise.resolve(json({ ok: true, job })));
    vi.stubGlobal("fetch", fetch);
    const key = new File(["PEM"], "private.pem");
    const signal = new AbortController().signal;
    await largeFileOperations.start(job.id, key, "test password", signal);
    const start = fetch.mock.calls[0];
    expect(start[0]).toBe("/api/jobs/opaque-id/start");
    expect([...start[1].body.entries()]).toEqual([["key", key], ["password", "test password"]]);
    await largeFileOperations.status(job.id, signal);
    await largeFileOperations.cancel(job.id, signal);
    await largeFileOperations.clear(job.id, signal);
    await largeFileOperations.abandon(job.id, signal);
    expect(fetch.mock.calls[4][0]).toBe("/api/jobs/opaque-id/abandon");
    for (const [url, init] of fetch.mock.calls.slice(1)) {
      expect(url).toMatch(/\/(status|cancel|clear|abandon)$/);
      expect(init).toEqual({ method: "POST", credentials: "same-origin", signal,
        ...(url.endsWith("/status") ? {} : { keepalive: true }) });
    }
  });

  it.each([null, {}, { ok: false }, { ok: "true" }])("requires explicit cleanup acknowledgement for %j", async (body) => {
    const fetch = vi.fn().mockImplementation(() => Promise.resolve(json(body)));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.clear(job.id)).rejects.toMatchObject({ code: "invalid_cleanup" });
    await expect(largeFileOperations.abandon(job.id)).rejects.toMatchObject({ code: "invalid_cleanup" });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("returns job_expired and rejects malformed job snapshots", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json({ error_code: "job_expired", message: "Expired" }, 410))
      .mockResolvedValueOnce(json({ ok: true, job: { ...job, processedBytes: 4 } }));
    vi.stubGlobal("fetch", fetch);
    await expect(largeFileOperations.status(job.id)).rejects.toMatchObject({ status: 410, code: "job_expired" });
    await expect(largeFileOperations.status(job.id)).rejects.toMatchObject({ code: "invalid_job" });
  });

  it("requests a download with a temporary POST form and no credential fields or blob fetch", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    let submitted: HTMLFormElement | null = null;
    vi.spyOn(HTMLFormElement.prototype, "submit").mockImplementation(function (this: HTMLFormElement) { submitted = this; });
    largeFileOperations.download("opaque/id");
    expect(submitted).not.toBeNull();
    expect(submitted!.getAttribute("action")).toBe("/api/jobs/opaque%2Fid/download");
    expect(submitted!.method).toBe("post");
    expect(submitted!.target).toBe("_blank");
    expect(submitted!.rel).toBe("noopener");
    expect(submitted!.elements).toHaveLength(0);
    expect(document.querySelector("form")).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });
});
