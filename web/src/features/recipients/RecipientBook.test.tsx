import { useState } from "react";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Health, InspectKeyOperation } from "../../api";
import { RecipientFields } from "../../components/RecipientFields";
import { useRecipients } from "../../hooks/useRecipients";
import { READY_HEALTH } from "../../test/fixtures";
import { RecipientProvider, RecipientsWorkflow } from "./RecipientBook";
import { readQr } from "./qr";

const health = { ...READY_HEALTH, maxRecipients: 16, multiRecipientFormatVersion: 5 };
const fp = (prefix: string) => `QE1-SHA3-256:${prefix.repeat(64)}`;
const inspect: InspectKeyOperation = async file => ({
  ok: true, display: {},
  keyInfo: file.name === "private.pem" ? { key_type: "private", kem: health.kem } : {
    key_type: "public", kem: health.kem, public_key_fingerprint: fp(file.name[0])
  }
});
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const checked = "I checked this fingerprint with its owner.";
const pem = (name: string) => new File(["PEM"], name);

function Selection({ service, check }: { service: Health; check: InspectKeyOperation }) {
  const recipients = useRecipients(service, check);
  return <>
    <RecipientFields id="test" recipients={recipients} maxPemBytes={service.maxPemBytes} disabled={false} />
    <output aria-label="Pins">{recipients.keys instanceof File ? recipients.expected :
      recipients.keys?.recipients.map(key => key.fingerprint).join(",")}</output>
  </>;
}

function App({ service = health, check = inspect }: { service?: Health; check?: InspectKeyOperation }) {
  const [choosing, setChoosing] = useState(false);
  return <RecipientProvider health={service} inspect={check}>
    {choosing ? <Selection service={service} check={check} /> : <RecipientsWorkflow onEncrypt={() => setChoosing(true)} />}
  </RecipientProvider>;
}

async function save(user: ReturnType<typeof userEvent.setup>, name: string, key: string, verify = true) {
  await user.click(button("Add key"));
  await user.upload(screen.getByLabelText("Public PEM file"), pem(key));
  await screen.findByText(fp(key[0]));
  await user.type(screen.getByLabelText("Display name"), name);
  if (verify) await user.click(screen.getByLabelText(checked));
  await user.click(button("Save recipient"));
}

describe("recipient address book", () => {
  beforeEach(() => {
    // jsdom has a dialog element, but no browser top layer.
    if ("showModal" in HTMLDialogElement.prototype) return;
    Object.defineProperties(HTMLDialogElement.prototype, {
      showModal: { configurable: true, value() { this.open = true; } },
      close: { configurable: true, value() { this.open = false; } }
    });
    return () => {
      Reflect.deleteProperty(HTMLDialogElement.prototype, "showModal");
      Reflect.deleteProperty(HTMLDialogElement.prototype, "close");
    };
  });

  it("uses explicit verification, merges a group without duplicate pins and preserves the remaining single pin", async () => {
    const user = userEvent.setup();
    render(<App />);
    await save(user, "Alice", "a.pem");
    await save(user, "Bob", "b.pem");
    await save(user, "Chris", "c.pem", false);
    await user.click(button("Groups"));
    await user.click(button("New group"));
    await user.type(screen.getByLabelText("Group name"), "Design");
    expect(screen.getByLabelText("Select Chris")).toBeDisabled();
    await user.click(screen.getByLabelText("Select Alice"));
    await user.click(screen.getByLabelText("Select Bob"));
    await user.click(button("Save group"));
    await user.click(button("Go to encryption"));
    await user.click(button("Address book"));
    await user.click(screen.getByLabelText("Select Alice"));
    await user.click(button("Groups"));
    await user.click(button(/Design/));
    expect(screen.getByText("2 of 16 selected")).toBeVisible();
    await user.click(button("Use selection"));
    await screen.findByText([fp("a"), fp("b")].join(","));
    await user.click(button("Remove recipient 1"));
    expect(screen.getByLabelText("Pins")).toHaveTextContent(fp("b"));
    await user.click(button("Remove recipient 1"));
    expect(screen.getByLabelText("Pins")).toBeEmptyDOMElement();
    expect(screen.getByLabelText("Recipient public key")).toBeInTheDocument();
  });

  it("rejects private keys and duplicates, and requires fresh confirmation on each attempted replacement", async () => {
    const user = userEvent.setup();
    render(<App />);
    await save(user, "Alice", "a.pem");
    await user.click(button(/Alice/));
    await user.click(button("Replace key"));
    const upload = screen.getByLabelText("Public PEM file");
    await user.upload(upload, pem("private.pem"));
    expect(await screen.findByRole("alert")).toHaveTextContent("A public key is required");
    const accept = button("Accept replacement");
    expect(accept).toBeDisabled();
    await user.upload(upload, pem("a-copy.pem"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/already belongs/);
    await user.upload(upload, pem("b.pem"));
    expect(await screen.findByText(fp("b"))).toBeVisible();
    expect(screen.getByText(fp("a"))).toBeVisible();
    expect(accept).toBeDisabled();
    await user.click(screen.getByLabelText(checked));
    expect(accept).toBeEnabled();
    await user.upload(upload, pem("c.pem"));
    expect(await screen.findByText(fp("c"))).toBeVisible();
    expect(accept).toBeDisabled();
    await user.click(screen.getByLabelText(checked));
    await user.click(accept);
    await user.click(button(/Alice/));
    expect(screen.getByText(fp("c"))).toBeVisible();
    expect(screen.queryByText(fp("a"))).toBeNull();
  });

  it("rechecks the full fingerprint after choosing a contact and blocks unexpected key changes", async () => {
    const user = userEvent.setup();
    const check = vi.fn<InspectKeyOperation>(inspect);
    render(<App check={check} />);
    await save(user, "Alice", "a.pem");
    await user.click(button("Go to encryption"));
    await user.click(button("Address book"));
    await user.click(screen.getByLabelText("Select Alice"));
    check.mockImplementationOnce(() => inspect(pem("b.pem")));
    await user.click(button("Use selection"));
    expect(await screen.findByRole("alert")).toHaveTextContent("does not match");
    expect(screen.getByLabelText("Pins")).toBeEmptyDOMElement();
  });

  it("drops the old group key after confirmed replacement and clears the book on a fresh page", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await save(user, "Alice", "a.pem");
    await user.click(button("Groups"));
    await user.click(button("New group"));
    await user.type(screen.getByLabelText("Group name"), "Office");
    await user.click(screen.getByLabelText("Select Alice"));
    await user.click(button("Save group"));
    await user.click(button("People"));
    await user.click(button(/Alice/));
    await user.click(button("Replace key"));
    await user.upload(screen.getByLabelText("Public PEM file"), pem("b.pem"));
    await user.click(await screen.findByLabelText(checked));
    await user.click(button("Accept replacement"));
    await user.click(button("Go to encryption"));
    await user.click(button("Address book"));
    await user.click(button("Groups"));
    await user.click(button(/Office/));
    await user.click(button("Use selection"));
    await screen.findByText(fp("b"), { selector: "output" });
    expect(screen.queryByText(fp("a"))).toBeNull();
    unmount();
    render(<App />);
    expect(screen.queryByText("Alice")).toBeNull();
    await user.click(button("Groups"));
    expect(screen.queryByText("Office")).toBeNull();
  });

  it("protects a manually entered fingerprint when adding saved recipients and enforces the active limit", async () => {
    const user = userEvent.setup();
    render(<App service={{ ...health, maxRecipients: 2 }} />);
    await save(user, "Alice", "a.pem");
    await save(user, "Bob", "b.pem");
    await user.click(button("Go to encryption"));
    const manual = screen.getByLabelText("Expected recipient fingerprint (optional)");
    await user.type(manual, fp("c"));
    await user.click(button("Address book"));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByLabelText("Select Alice"));
    await user.click(dialog.getByLabelText("Select Bob"));
    expect(button("Use selection")).toBeDisabled();
    expect(dialog.getByRole("alert")).toHaveTextContent("Select up to 2");
    await user.click(dialog.getByLabelText("Select Bob"));
    await user.click(button("Use selection"));
    expect(manual).toHaveValue(fp("c"));
    expect(screen.getByLabelText("Pins")).toBeEmptyDOMElement();
    await user.upload(screen.getByLabelText("Recipient public key"), pem("c.pem"));
    await screen.findByText([fp("c"), fp("a")].join(","));
  });

  it("only imports one public PEM from a bounded QR image", async () => {
    const detect = vi.fn();
    class Reader {
      detect = detect;
      static getSupportedFormats = async () => ["qr_code"];
    }
    const image = new File(["sample"], "code.png", { type: "image/png" });
    const text = "-----BEGIN PQC PUBLIC KEY-----\nSAMPLE\n-----END PQC PUBLIC KEY-----";
    expect(await readQr(Reader, image, 2)).toBeNull();
    expect(detect).not.toHaveBeenCalled();
    detect.mockResolvedValueOnce([{ rawValue: text }, { rawValue: text }])
      .mockResolvedValueOnce([{ rawValue: "https://example.invalid" }])
      .mockResolvedValueOnce([{ rawValue: text }])
      .mockResolvedValueOnce([{ rawValue: text }]);
    expect(await readQr(Reader, image, 100)).toBeNull();
    expect(await readQr(Reader, image, 100)).toBeNull();
    expect(await readQr(Reader, image, 10)).toBeNull();
    expect(await readQr(Reader, image, 100)).toHaveProperty("name", "qr-public.pem");
  });
});
