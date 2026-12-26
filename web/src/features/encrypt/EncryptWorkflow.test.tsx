import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { confirmReview } from "../../components/ReviewForm.test-utils";
import { ApiError, type EncryptionKeys } from "../../api";
import { READY_HEALTH } from "../../test/fixtures";
import { EncryptWorkflow } from "./EncryptWorkflow";

const TEST_PUBLIC_KEY_FINGERPRINT = `QE1-SHA3-256:${"a".repeat(64)}`;
const GROUP_HEALTH = { ...READY_HEALTH, maxRecipients: 16, multiRecipientFormatVersion: 5 };

function publicKeyInspection(fingerprint = TEST_PUBLIC_KEY_FINGERPRINT) {
  return {
    ok: true,
    keyInfo: {
      kem: READY_HEALTH.kem,
      key_type: "public" as const,
      public_key_fingerprint: fingerprint
    },
    display: {
      "Key Type": "Public",
      Algorithm: READY_HEALTH.kem,
      "Public Key Fingerprint": fingerprint
    }
  };
}

async function prepareEncryption(user: ReturnType<typeof userEvent.setup>) {
  await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
  await user.upload(screen.getByLabelText("Recipient public key"), new File(["PEM"], "recipient.pem"));
  await screen.findByText("Compatible public key");
}

describe("EncryptWorkflow", () => {
  it("reviews before sending and keeps the selected inputs when editing", async () => {
    const user = userEvent.setup();
    const encrypt = vi.fn().mockResolvedValue({ filename: "updated.pqc", blob: new Blob() });
    render(<EncryptWorkflow health={READY_HEALTH} inspect={vi.fn().mockResolvedValue(publicKeyInspection())}
      encrypt={encrypt} save={vi.fn()} />);
    await prepareEncryption(user);
    const opener = screen.getByRole("button", { name: "Review encryption" });
    const output = screen.getByLabelText("Output filename");
    const form = output.closest("form")!;
    await user.click(output);
    await user.keyboard("{Enter}");
    const edit = screen.getByRole("button", { name: "Edit selection" });
    expect(edit).toHaveFocus();
    const review = screen.getByRole("region", { name: "Review encryption" });
    expect(review).toHaveTextContent("report.pdf");
    expect(review).toHaveTextContent("report_encrypted.pqc");
    expect(review).toHaveTextContent("recipient.pem");
    expect(review).toHaveTextContent(TEST_PUBLIC_KEY_FINGERPRINT);
    expect(form).not.toBeVisible();
    fireEvent.submit(form);
    expect(encrypt).not.toHaveBeenCalled();

    await user.click(edit);
    expect(opener).toHaveFocus();
    expect(output).toHaveValue("report_encrypted.pqc");
    await user.clear(output);
    expect(opener).toBeDisabled();
    await user.type(output, "updated.pqc");
    await user.click(opener);
    expect(screen.getByRole("region", { name: "Review encryption" })).toHaveTextContent("updated.pqc");
    expect(encrypt).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Encrypt file" }));
    expect(encrypt).toHaveBeenCalledTimes(1);
    expect(encrypt).toHaveBeenCalledWith(expect.any(File), expect.any(File), "updated.pqc", expect.any(AbortSignal));
  });

  it("blocks an incomplete or mismatched group and sends a pin for every selected recipient", async () => {
    const user = userEvent.setup();
    const other = `QE1-SHA3-256:${"b".repeat(64)}`;
    const inspect = vi.fn().mockResolvedValueOnce(publicKeyInspection()).mockResolvedValueOnce(publicKeyInspection(other));
    const encrypt = vi.fn().mockResolvedValue({ filename: "shared.pqc", blob: new Blob() });
    render(<EncryptWorkflow health={GROUP_HEALTH} inspect={inspect} encrypt={encrypt} save={vi.fn()} />);
    await prepareEncryption(user);
    await user.click(screen.getByRole("button", { name: "Add recipient" }));
    expect(screen.getByLabelText("Recipient 2 public key")).toHaveFocus();
    const submit = screen.getByRole("button", { name: "Review encryption" });
    expect(submit).toBeDisabled();
    const key = new File(["second"], "second.pem");
    await user.upload(screen.getByLabelText("Recipient 2 public key"), key);
    expect(await screen.findByText(other)).toBeVisible();
    const field = screen.getByLabelText("Expected recipient 2 fingerprint (optional)");
    fireEvent.change(field, { target: { value: TEST_PUBLIC_KEY_FINGERPRINT } });
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(submit).toBeDisabled();
    fireEvent.submit(field.closest("form")!);
    expect(encrypt).not.toHaveBeenCalled();
    fireEvent.change(field, { target: { value: ` ${other} ` } });
    expect(screen.getByText("New file format version").nextSibling).toHaveTextContent("5");
    await user.click(submit);
    expect(encrypt).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Encrypt file" }));
    expect(encrypt).toHaveBeenCalledWith(expect.any(File), { recipients: [
      { file: expect.objectContaining({ name: "recipient.pem" }), fingerprint: TEST_PUBLIC_KEY_FINGERPRINT },
      { file: key, fingerprint: other }
    ] }, "report_encrypted.pqc", expect.any(AbortSignal));
  });

  it("inspects multiple keys sequentially, blocks duplicates, and keeps the remaining key's expectation after removal", async () => {
    const user = userEvent.setup();
    let finish!: (value: ReturnType<typeof publicKeyInspection>) => void;
    const inspect = vi.fn().mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
      .mockResolvedValueOnce(publicKeyInspection());
    const encrypt = vi.fn().mockResolvedValue({ filename: "report.pqc", blob: new Blob() });
    render(<EncryptWorkflow health={GROUP_HEALTH} inspect={inspect} encrypt={encrypt} save={vi.fn()} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    const second = new File(["PEM"], "copy.pem");
    await user.upload(screen.getByLabelText("Recipient public key"), [new File(["PEM"], "original.pem"), second]);
    expect(inspect).toHaveBeenCalledTimes(1);
    const submit = screen.getByRole("button", { name: "Review encryption" });
    expect(submit).toBeDisabled();
    await act(async () => finish(publicKeyInspection()));
    expect(inspect).toHaveBeenCalledTimes(2);
    expect(await screen.findByText(/already in the recipient list/)).toBeVisible();
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Expected recipient 2 fingerprint (optional)"), { target: { value: TEST_PUBLIC_KEY_FINGERPRINT } });
    await user.click(screen.getByRole("button", { name: "Remove recipient 1" }));
    expect(screen.getByLabelText("Recipient public key")).toHaveFocus();
    expect(screen.getByLabelText("Expected recipient fingerprint (optional)")).toHaveValue(TEST_PUBLIC_KEY_FINGERPRINT);
    await user.click(submit);
    expect(encrypt).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Encrypt file" }));
    expect(encrypt).toHaveBeenCalledWith(expect.any(File), second, "report_encrypted.pqc", expect.any(AbortSignal), TEST_PUBLIC_KEY_FINGERPRINT);
  });

  it.each([GROUP_HEALTH, READY_HEALTH])("rejects a drop exceeding the service limit as a whole (%#)", async health => {
    const inspect = vi.fn();
    render(<EncryptWorkflow health={health} inspect={inspect} encrypt={vi.fn()} />);
    const files = Array.from({ length: (health.maxRecipients ?? 1) + 1 }, (_, index) => new File(["key"], `${index}.pem`));
    const picker = screen.getByLabelText("Recipient public key");
    fireEvent.drop(picker.closest("label")!, { dataTransfer: { files } });
    expect(screen.getByText(/No keys from this selection were added/)).toBeVisible();
    expect(inspect).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
  });

  it("checks the combined key size before inspection and resumes after removing an excess key", async () => {
    const user = userEvent.setup();
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    render(<EncryptWorkflow health={{ ...GROUP_HEALTH, maxPemBytes: 5 }} inspect={inspect} encrypt={vi.fn()} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    await user.upload(screen.getByLabelText("Recipient public key"), [new File(["PEM"], "first.pem"), new File(["PEM"], "second.pem")]);
    expect(screen.getByRole("alert")).toHaveTextContent("combined recipient keys exceed the 5 B limit");
    expect(inspect).not.toHaveBeenCalled();
    const submit = screen.getByRole("button", { name: "Review encryption" });
    expect(submit).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Remove recipient 2" }));
    await screen.findByText("Compatible public key");
    expect(inspect).toHaveBeenCalledTimes(1);
    expect(submit).toBeEnabled();
  });

  it.each(["QE1-SHA3-256:abc", `QE1-SHA3-256:${"A".repeat(64)}`, `QE1-SHA3-256:${"b".repeat(64)}`, `QE1-SHA3-256:\n${"a".repeat(64)}`])(
    "blocks encryption when the expected fingerprint is malformed or mismatched (%s)", async (expected) => {
      const user = userEvent.setup();
      const encrypt = vi.fn();
      render(<EncryptWorkflow health={READY_HEALTH} inspect={vi.fn().mockResolvedValue(publicKeyInspection())} encrypt={encrypt} />);
      await prepareEncryption(user);
      const field = screen.getByLabelText("Expected recipient fingerprint (optional)");
      expect(field).toHaveValue("");
      await user.type(field, expected);
      expect(field).toHaveAttribute("aria-invalid", "true");
      expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
      fireEvent.submit(field.closest("form")!);
      expect(encrypt).not.toHaveBeenCalled();
    }
  );

  it("trims and forwards the independently entered matching fingerprint", async () => {
    const user = userEvent.setup();
    const encrypt = vi.fn().mockResolvedValue({ filename: "report.pqc", blob: new Blob(["encrypted"]) });
    render(<EncryptWorkflow health={READY_HEALTH} inspect={vi.fn().mockResolvedValue(publicKeyInspection())} encrypt={encrypt} save={vi.fn()} />);
    await prepareEncryption(user);
    const field = screen.getByRole("textbox", { name: "Expected recipient fingerprint (optional)" });
    expect(field).toHaveAttribute("rows", "2");
    await user.type(field, `\n  ${TEST_PUBLIC_KEY_FINGERPRINT}  \n`);
    expect(screen.getByText("Expected fingerprint matches the selected public key.")).toBeVisible();
    await confirmReview(user, "Encrypt file");
    expect(encrypt).toHaveBeenCalledWith(expect.any(File), expect.any(File), "report_encrypted.pqc", expect.any(AbortSignal), TEST_PUBLIC_KEY_FINGERPRINT);
  });

  it("blocks a supplied expectation on an older service but preserves optional encryption", async () => {
    const user = userEvent.setup();
    const encrypt = vi.fn();
    render(<EncryptWorkflow health={{ ...READY_HEALTH, supportsRecipientFingerprint: undefined }} inspect={vi.fn().mockResolvedValue(publicKeyInspection())} encrypt={encrypt} />);
    await prepareEncryption(user);
    const field = screen.getByLabelText("Expected recipient fingerprint (optional)");
    await user.type(field, TEST_PUBLIC_KEY_FINGERPRINT);
    expect(screen.getByText("Restart an updated local service to enforce the expected recipient fingerprint.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
    expect(screen.queryByText("Expected fingerprint matches the selected public key.")).not.toBeInTheDocument();
    await user.clear(field);
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeEnabled();
    expect(encrypt).not.toHaveBeenCalled();
  });

  it("retains the expected fingerprint while revoking stale matches on key changes", async () => {
    const user = userEvent.setup();
    let resolveOld!: (value: ReturnType<typeof publicKeyInspection>) => void;
    let resolveCurrent!: (value: ReturnType<typeof publicKeyInspection>) => void;
    const inspect = vi.fn().mockResolvedValueOnce(publicKeyInspection())
      .mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveCurrent = resolve; }));
    render(<EncryptWorkflow health={READY_HEALTH} inspect={inspect} encrypt={vi.fn()} />);
    await prepareEncryption(user);
    const field = screen.getByLabelText("Expected recipient fingerprint (optional)");
    await user.type(field, TEST_PUBLIC_KEY_FINGERPRINT);
    expect(screen.getByText("Expected fingerprint matches the selected public key.")).toBeVisible();
    await user.upload(screen.getByLabelText("Recipient public key"), new File(["old"], "old.pem"));
    expect(field).toHaveValue(TEST_PUBLIC_KEY_FINGERPRINT);
    expect(screen.queryByText("Expected fingerprint matches the selected public key.")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
    await user.upload(screen.getByLabelText("Recipient public key"), new File(["current"], "current.pem"));
    await act(async () => resolveCurrent({ ...publicKeyInspection(), keyInfo: { ...publicKeyInspection().keyInfo, public_key_fingerprint: `QE1-SHA3-256:${"b".repeat(64)}` } }));
    await act(async () => resolveOld(publicKeyInspection()));
    expect(screen.getByText(/The expected fingerprint does not match/)).toBeVisible();
    expect(screen.queryByText("Expected fingerprint matches the selected public key.")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
  });

  it("encrypts with a compatible public key and saves the returned file", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const encrypt = vi.fn().mockResolvedValue({
      filename: "report_encrypted.pqc",
      blob: new Blob(["ciphertext"])
    });
    const save = vi.fn();
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={save} />);

    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    await user.upload(
      screen.getByLabelText("Recipient public key"),
      new File(["PEM"], "recipient.pem", { type: "application/x-pem-file" })
    );

    expect(await screen.findByText("Compatible public key")).toBeVisible();
    expect(screen.getByText(TEST_PUBLIC_KEY_FINGERPRINT)).toBeVisible();
    expect(
      screen.getByText(
        "Compare this complete fingerprint with the recipient over a separate trusted channel before encrypting."
      )
    ).toBeVisible();
    expect(screen.queryByText("PEM")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Output filename")).toHaveValue("report_encrypted.pqc");

    await confirmReview(user, "Encrypt file");

    await waitFor(() =>
      expect(encrypt).toHaveBeenCalledWith(
        expect.objectContaining({ name: "report.pdf" }),
        expect.objectContaining({ name: "recipient.pem" }),
        "report_encrypted.pqc",
        expect.any(AbortSignal)
      )
    );
    expect(save).toHaveBeenCalledWith(expect.objectContaining({ filename: "report_encrypted.pqc" }));
    expect(await screen.findByText(/saved report_encrypted\.pqc/i)).toBeVisible();
    expect(screen.getByText("New file format version").nextElementSibling).toHaveTextContent("4");
  });

  it("reports a browser download failure separately from a service failure", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const encrypt = vi.fn().mockResolvedValue({
      filename: "report_encrypted.pqc",
      blob: new Blob(["ciphertext"])
    });
    const save = vi.fn(() => {
      throw new TypeError("browser download failed");
    });
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={save} />);
    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");

    expect(
      await screen.findByText("The file was encrypted, but the download could not start. Try encrypting it again.")
    ).toBeVisible();
    expect(screen.queryByText(/could not reach the local service/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/saved report_encrypted\.pqc/i)).not.toBeInTheDocument();
  });

  it("keeps encryption disabled with a textual reason when the plaintext is oversized", async () => {
    const health = { ...READY_HEALTH, maxFileBytes: 3 };
    const encrypt = vi.fn();
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={health} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["four"], "report.pdf"));

    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
    expect(screen.getByText(/exceeds the 3 byte limit/i)).toBeVisible();
    expect(encrypt).not.toHaveBeenCalled();
  });

  it("keeps encryption disabled when inspection finds a private key", async () => {
    const inspect = vi.fn().mockResolvedValue({
      ok: true,
      keyInfo: {
        kem: READY_HEALTH.kem,
        key_type: "private"
      },
      display: {
        "Key Type": "Encrypted private key",
        Algorithm: READY_HEALTH.kem
      }
    });
    const user = userEvent.setup();

    render(<EncryptWorkflow health={READY_HEALTH} inspect={inspect} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    await user.upload(screen.getByLabelText("Recipient public key"), new File(["PEM"], "recipient.pem"));

    expect(await screen.findByText(/a public key is required/i)).toBeVisible();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
  });

  it.each([undefined, `QE1-SHA3-256:${"A".repeat(64)}`, `${TEST_PUBLIC_KEY_FINGERPRINT}\n`])(
    "keeps encryption disabled when a same-suite public key has no valid fingerprint (%s)",
    async (publicKeyFingerprint) => {
      const inspect = vi.fn().mockResolvedValue({
        ok: true,
        keyInfo: {
          kem: READY_HEALTH.kem,
          key_type: "public",
          ...(publicKeyFingerprint ? { public_key_fingerprint: publicKeyFingerprint } : {})
        },
        display: { "Key Type": "Public", Algorithm: READY_HEALTH.kem }
      });
      const encrypt = vi.fn();
      const user = userEvent.setup();

      render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} />);
      await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
      await user.upload(screen.getByLabelText("Recipient public key"), new File(["PEM"], "recipient.pem"));

      expect(await screen.findByText("The recipient public key did not provide a valid fingerprint.")).toBeVisible();
      expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
      expect(screen.queryByText(/compare this complete fingerprint/i)).not.toBeInTheDocument();
      expect(encrypt).not.toHaveBeenCalled();
    }
  );

  it("does not submit a second encryption request while one is in progress", async () => {
    let resolveEncryption: (value: { filename: string; blob: Blob }) => void;
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const encrypt = vi.fn(
      (_file: File, _publicKey: EncryptionKeys, _outputFilename: string, _signal?: AbortSignal) =>
        new Promise<{ filename: string; blob: Blob }>((resolve) => {
          resolveEncryption = resolve;
        })
    );
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    await user.upload(screen.getByLabelText("Recipient public key"), new File(["PEM"], "recipient.pem"));
    await screen.findByText("Compatible public key");

    await confirmReview(user, "Encrypt file");
    await user.click(screen.getByRole("button", { name: "Encrypting locally" }));

    expect(encrypt).toHaveBeenCalledTimes(1);
    expect(screen.getByLabelText("File to encrypt")).toBeDisabled();
    expect(screen.getByLabelText("Recipient public key")).toBeDisabled();
    expect(screen.getByLabelText("Output filename")).toBeDisabled();
    expect(encrypt.mock.calls[0]?.[3]).toBeInstanceOf(AbortSignal);
    resolveEncryption!({ filename: "report_encrypted.pqc", blob: new Blob(["ciphertext"]) });
    expect(await screen.findByText(/saved report_encrypted\.pqc/i)).toBeVisible();
  });

  it("does not accept a public key from a different hybrid suite", async () => {
    const inspect = vi.fn().mockResolvedValue({
      ok: true,
      keyInfo: {
        kem: "Kyber768",
        key_type: "public",
        public_key_fingerprint: `QE1-SHA3-256:${"b".repeat(64)}`
      },
      display: { "Key Type": "Public", Algorithm: "Kyber768" }
    });
    const user = userEvent.setup();

    render(<EncryptWorkflow health={READY_HEALTH} inspect={inspect} />);
    await user.upload(screen.getByLabelText("File to encrypt"), new File(["report"], "report.pdf"));
    await user.upload(screen.getByLabelText("Recipient public key"), new File(["PEM"], "recipient.pem"));

    expect(await screen.findByText(/encryption requires ML-KEM-768\+X25519-v2/i)).toBeVisible();
    expect(screen.getByRole("button", { name: "Review encryption" })).toBeDisabled();
  });

  it("aborts an in-flight encryption request on unmount", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const encrypt = vi.fn(
      (_file: File, _publicKey: EncryptionKeys, _outputFilename: string, _signal?: AbortSignal) =>
        new Promise<{ filename: string; blob: Blob }>(() => undefined)
    );
    const user = userEvent.setup();
    const { unmount } = render(
      <EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />
    );

    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");
    await waitFor(() => expect(encrypt).toHaveBeenCalledTimes(1));
    const signal = encrypt.mock.calls[0]?.[3] as AbortSignal;

    unmount();

    expect(signal.aborted).toBe(true);
  });

  it("preserves backend guidance and distinguishes network failure", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const user = userEvent.setup();
    const backendFailure = vi.fn().mockRejectedValue(
      new ApiError(503, "backend_unavailable", "Post-quantum backend is not ready.")
    );
    const { unmount } = render(
      <EncryptWorkflow encrypt={backendFailure} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />
    );

    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");
    expect(await screen.findByText("Post-quantum backend is not ready.")).toBeVisible();

    unmount();
    const networkFailure = vi.fn().mockRejectedValue(new TypeError("fetch failed: private socket detail"));
    render(<EncryptWorkflow encrypt={networkFailure} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />);
    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");

    expect(await screen.findByText("Could not reach the local service. Check that it is running and try again.")).toBeVisible();
    expect(screen.queryByText(/private socket detail/i)).not.toBeInTheDocument();
  });

  it("preserves safe recipient-key guidance from the local API", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const encrypt = vi.fn().mockRejectedValue(
      new ApiError(
        400,
        "legacy_public_key",
        "Generate a new ML-KEM-768+X25519-v2 public key for encryption."
      )
    );
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />);
    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");

    expect(
      await screen.findByText("Generate a new ML-KEM-768+X25519-v2 public key for encryption.")
    ).toBeVisible();
  });

  it("does not render an AbortError as an encryption failure", async () => {
    const inspect = vi.fn().mockResolvedValue(publicKeyInspection());
    const aborted = new Error("request aborted");
    aborted.name = "AbortError";
    const encrypt = vi.fn().mockRejectedValue(aborted);
    const user = userEvent.setup();

    render(<EncryptWorkflow encrypt={encrypt} health={READY_HEALTH} inspect={inspect} save={vi.fn()} />);
    await prepareEncryption(user);
    await confirmReview(user, "Encrypt file");

    await waitFor(() => expect(screen.getByRole("button", { name: "Review encryption" })).toBeEnabled());
    expect(screen.queryByText("Encryption failed")).not.toBeInTheDocument();
  });
});
