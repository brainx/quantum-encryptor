import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";
import { LARGE_FILE_RECOVERY_KEY } from "../web/src/lib/largeFileRecovery.ts";

const baseUrl = process.env.UI_NATIVE_URL ?? "http://127.0.0.1:4000/";
const password = "correct horse battery staple";
const updatedPassword = "new correct horse battery staple";
const inputBytes = Buffer.from("native browser round trip");
const screenshotDirectory = process.env.UI_SCREENSHOT_DIR
  ? path.resolve(process.env.UI_SCREENSHOT_DIR)
  : process.argv.includes("--screenshots")
    ? path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../docs/screenshots")
    : null;
let checkStage = "browser setup";

async function capture(page, filename) {
  const previousStage = checkStage;
  checkStage = `${filename}: viewport bounds`;
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true,
    "The workflow must fit its viewport without horizontal scrolling.");
  checkStage = `${filename}: accessibility`;
  const accessibility = await new AxeBuilder({ page }).analyze();
  assert.deepEqual(accessibility.violations.map(({ id, impact }) => ({ id, impact })), [],
    "The native workflow must pass automated accessibility checks.");
  if (screenshotDirectory) {
    checkStage = `${filename}: screenshot`;
    await mkdir(screenshotDirectory, { recursive: true });
    await page.screenshot({ path: path.join(screenshotDirectory, filename), fullPage: true });
  }
  checkStage = previousStage;
}

async function selectExpectedRecipient(page, fingerprint, submitLabel) {
  const input = page.getByLabel("Expected recipient fingerprint (optional)", { exact: true });
  const submit = page.getByRole("button", { name: submitLabel, exact: true });
  const different = `${fingerprint.slice(0, -1)}${fingerprint.endsWith("0") ? "1" : "0"}`;
  await input.fill(fingerprint);
  await page.getByText("Expected fingerprint matches the selected public key.", { exact: true }).waitFor();
  assert.equal(await submit.isEnabled(), true, "The matching key must be ready before testing a mismatch.");
  await input.fill(different);
  await page.getByText("The expected fingerprint does not match the selected public key. Check the key and trusted fingerprint before encrypting.", { exact: true }).waitFor();
  assert.equal(await submit.isDisabled(), true, "A mismatching expected recipient must block submission.");
  await input.fill(fingerprint);
  await page.getByText("Expected fingerprint matches the selected public key.", { exact: true }).waitFor();
  assert.equal(await submit.isEnabled(), true, "A matching expected recipient must permit submission.");
}

async function checkServerRecipientGuard(page, publicKeyPath, fingerprint) {
  const different = `${fingerprint.slice(0, -1)}${fingerprint.endsWith("0") ? "1" : "0"}`;
  const request = page.context().request;
  const headers = { Origin: new URL(baseUrl).origin };
  const publicKey = { name: "recipient-public.pem", mimeType: "application/x-pem-file", buffer: await readFile(publicKeyPath) };
  const response = await page.context().request.post(new URL("/api/files/encrypt", baseUrl).href, {
    headers,
    multipart: {
      file: { name: "sample.txt", mimeType: "text/plain", buffer: inputBytes },
      public_key: publicKey,
      expected_recipient_fingerprint: different
    }
  });
  assert.equal(response.status(), 400, "The backend must independently reject a mismatching recipient.");
  assert.equal((await response.json()).error_code, "recipient_fingerprint_mismatch");

  const reserved = await request.post(new URL("/api/jobs", baseUrl).href, {
    headers, multipart: { mode: "encrypt", filename: "sample.txt", size: String(inputBytes.length) }
  });
  assert.equal(reserved.ok(), true);
  const { job } = await reserved.json();
  const jobUrl = (action) => new URL(`/api/jobs/${encodeURIComponent(job.id)}/${action}`, baseUrl).href;
  try {
    const uploaded = await request.put(jobUrl("upload"), {
      headers: { ...headers, "Content-Type": "application/octet-stream" }, data: inputBytes
    });
    assert.equal(uploaded.ok(), true);
    const started = await request.post(jobUrl("start"), {
      headers, multipart: { key: publicKey, expected_recipient_fingerprint: different }
    });
    assert.equal(started.ok(), true);
    let state = (await started.json()).job;
    for (let attempt = 0; state.state === "running" && attempt < 50; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const status = await request.post(jobUrl("status"), { headers });
      assert.equal(status.ok(), true);
      state = (await status.json()).job;
    }
    assert.equal(state.state, "failed", "A wrong expected recipient must fail the native large-file job.");
    assert.equal(state.error.code, "recipient_fingerprint_mismatch");
    assert.equal(state.result, undefined, "A mismatching recipient must not publish an encrypted result.");
  } finally {
    await request.post(jobUrl("cancel"), { headers });
    const cleared = await request.post(jobUrl("clear"), { headers });
    assert.equal(cleared.ok(), true, "The recipient-check fixture must release its temporary files.");
  }
}

function assertReadyHealth(health) {
  const requiredCapabilities = ["generate", "encrypt", "decrypt"];
  const isReady = Boolean(
    health?.ok &&
      health.backendReady &&
      requiredCapabilities.every((capability) => health.capabilities?.[capability]?.available)
  );

  assert.equal(isReady, true, "The native local engine is not ready for key generation, encryption, and decryption.");
}

async function saveDownload(download, destination) {
  await download.saveAs(destination);
  return destination;
}

async function downloadFromButton(page, name, destination) {
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name, exact: true }).click();
  return saveDownload(await downloadPromise, destination);
}

async function openWorkflow(page, name, mode) {
  const nav = page.getByRole("navigation", { name: "Workflows", exact: true });
  await nav.getByRole("button", { name, exact: true }).click();
  if (mode) await page.getByRole("main").getByRole("button", { name: mode, exact: true }).click();
}

async function openKeyTool(page, name) {
  await openWorkflow(page, "My keys");
  await page.getByRole("main").getByRole("button", { name, exact: true }).click();
}

async function decryptFromUi(page, encryptedPath, privateKeyPath, decryptedPath, privateKeyPassword = password) {
  await openWorkflow(page, "Decrypt");
  await page.getByRole("heading", { name: "Decrypt a file" }).waitFor();
  await page.getByLabel("Encrypted file").setInputFiles(encryptedPath);
  await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
  await page
    .getByText("Supported encrypted private key; match not yet verified", { exact: true })
    .waitFor({ state: "visible" });
  await page.getByLabel("Private key password", { exact: true }).fill(privateKeyPassword);
  await page.getByRole("button", { name: "Review decryption", exact: true }).click();
  const decryptedDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Decrypt file" }).click();
  await saveDownload(await decryptedDownload, decryptedPath);
  await page.getByText("File decrypted", { exact: true }).waitFor({ state: "visible" });
}

async function generatePair(page, publicKeyPath, privateKeyPath) {
  await openKeyTool(page, "Generate keys");
  await page.getByRole("heading", { name: "Generate keys" }).waitFor();
  await page.getByLabel("Private key password", { exact: true }).fill(password);
  await page.getByLabel("Confirm private key password").fill(password);
  const generatedResponse = page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/keys/generate" && response.request().method() === "POST"
  );
  await page.getByRole("button", { name: "Generate key pair" }).click();
  const fingerprint = (await (await generatedResponse).json()).publicKeyFingerprint;
  assert.match(fingerprint, /^QE1-SHA3-256:[0-9a-f]{64}$/);
  await page.getByText("Key pair generated", { exact: true }).waitFor({ state: "visible" });
  await downloadFromButton(page, "Download public key", publicKeyPath);
  await downloadFromButton(page, "Download encrypted private key", privateKeyPath);
  await page.getByRole("button", { name: "Clear generated keys" }).click();
  assert.equal(await page.getByRole("button", { name: "Download public key" }).count(), 0);
  assert.equal(await page.getByRole("button", { name: "Download encrypted private key" }).count(), 0);
  return fingerprint;
}

async function runMultiRecipientRoundTrip(page, directory, inputPath, publicKeyPath, privateKeyPath, fingerprint) {
  const secondPublic = path.join(directory, "second-public.pem");
  const secondPrivate = path.join(directory, "second-private.pem");
  const secondFingerprint = await generatePair(page, secondPublic, secondPrivate);
  assert.notEqual(fingerprint, secondFingerprint);

  await openWorkflow(page, "Encrypt");
  await page.getByLabel("File to encrypt").setInputFiles(inputPath);
  await page.getByLabel("Recipient public key", { exact: true }).setInputFiles(publicKeyPath);
  await page.getByText("Compatible public key", { exact: true }).waitFor();
  await selectExpectedRecipient(page, fingerprint, "Review encryption");
  await page.getByRole("button", { name: "Add recipient", exact: true }).click();
  assert.equal(await page.getByRole("button", { name: "Review encryption", exact: true }).isEnabled(), false);
  await page.getByLabel("Recipient 2 public key", { exact: true }).setInputFiles(secondPublic);
  await page.getByLabel("Expected recipient 2 fingerprint (optional)", { exact: true }).fill(secondFingerprint);
  await page.getByText("Expected fingerprint matches the selected public key.", { exact: true }).nth(1).waitFor();
  await capture(page, "custom-web-multiple-recipients.png");
  await page.setViewportSize({ width: 390, height: 844 });
  await capture(page, "custom-web-multiple-recipients-mobile.png");
  assert.equal(await page.locator(".recipient-fingerprint-input").evaluateAll((fields) =>
    fields.length === 2 && fields.every(field => field.scrollHeight <= field.clientHeight)
  ), true, "Both fingerprints should fit in their fields on mobile.");
  // Reuse both independently generated keys through the tab-only address book.
  await page.setViewportSize({ width: 1440, height: 900 });
  await openWorkflow(page, "Recipients");
  for (const [name, pem, id] of [["Alex Morgan", publicKeyPath, fingerprint], ["Maya Chen", secondPublic, secondFingerprint]]) {
    await page.getByRole("button", { name: "Add key" }).click();
    await page.getByLabel("Public PEM file", { exact: true }).setInputFiles(pem);
    await page.getByText(id, { exact: true }).waitFor();
    await page.getByLabel("Display name").fill(name);
    await page.getByRole("checkbox", { name: "I checked this fingerprint with its owner." }).check();
    await page.getByRole("button", { name: "Save recipient" }).click();
  }
  await page.getByRole("button", { name: "Groups", exact: true }).click();
  await page.getByRole("button", { name: "New group" }).click();
  await page.getByLabel("Group name").fill("Project team");
  await page.getByLabel("Select Alex Morgan").check();
  await page.getByLabel("Select Maya Chen").check();
  await page.getByRole("button", { name: "Save group" }).click();
  await openWorkflow(page, "Encrypt");
  await page.getByLabel("File to encrypt").setInputFiles(inputPath);
  await page.getByRole("button", { name: "Address book" }).click();
  await page.getByRole("button", { name: "Groups", exact: true }).click();
  await page.getByRole("button", { name: /Project team/ }).click();
  await page.getByRole("button", { name: "Use selection" }).click();
  await page.getByRole("button", { name: "Review encryption", exact: true }).waitFor();
  await page.getByText("Verified", { exact: true }).nth(1).waitFor();
  await capture(page, "custom-web-address-book.png");
  await page.setViewportSize({ width: 390, height: 844 });
  const encrypted = path.join(directory, "shared.pqc");
  await page.getByRole("button", { name: "Review encryption", exact: true }).click();
  await capture(page, "custom-web-mobile-review.png");
  await downloadFromButton(page, "Encrypt file", encrypted);
  assert.equal((await readFile(encrypted)).readUInt16BE(6), 5);
  await page.setViewportSize({ width: 1440, height: 900 });

  for (const [index, key] of [privateKeyPath, secondPrivate].entries()) {
    if (index) await openKeyTool(page, "Inspect key");
    const restored = path.join(directory, `shared-${index}.txt`);
    await decryptFromUi(page, encrypted, key, restored);
    assert.deepEqual(await readFile(restored), inputBytes, "Each recipient must recover the original bytes.");
  }
  return secondFingerprint;
}

async function runBatchRoundTrips(page, temporaryDirectory, publicKeyPath, privateKeyPath, fingerprint) {
  const inputs = [
    { filename: "batch-text.txt", bytes: Buffer.from("Batch browser round trip\nUTF-8: café, 日本語, 🔐\n") },
    { filename: "batch-binary.bin", bytes: Buffer.from(Array.from({ length: 512 }, (_, index) => index % 256)) }
  ];
  for (const input of inputs) {
    await writeFile(path.join(temporaryDirectory, input.filename), input.bytes);
  }

  const downloads = [];
  const recordDownload = (download) => downloads.push(download);
  page.on("download", recordDownload);
  try {
    await openWorkflow(page, "Encrypt", "Batch");
    await page.getByRole("heading", { name: "Encrypt multiple files" }).waitFor();
    await page.getByLabel("Files to encrypt", { exact: true }).setInputFiles(
      inputs.map((input) => path.join(temporaryDirectory, input.filename))
    );
    await page.getByLabel("Recipient public key", { exact: true }).setInputFiles(publicKeyPath);
    await page.getByText("Compatible public key", { exact: true }).waitFor({ state: "visible" });
    await selectExpectedRecipient(page, fingerprint, "Review encryption");
    await page.getByRole("button", { name: "Review encryption", exact: true }).click();
    await page.getByRole("button", { name: "Encrypt batch", exact: true }).click();

    const results = page.getByRole("list", { name: "File encryption results" });
    for (const input of inputs) {
      await results.getByRole("button", { name: `Download ${input.filename}.pqc`, exact: true })
        .waitFor({ state: "visible" });
    }
    assert.equal(downloads.length, 0, "Batch encryption must wait for explicit per-file downloads.");

    for (const [index, input] of inputs.entries()) {
      await downloadFromButton(page, `Download ${input.filename}.pqc`, path.join(temporaryDirectory, `${input.filename}.pqc`));
      assert.equal(downloads.length, index + 1, "Each batch download button must download exactly one result.");
    }

    await openWorkflow(page, "Decrypt", "Batch");
    await page.getByRole("heading", { name: "Decrypt multiple files", exact: true }).waitFor();
    await page.getByLabel("Files to decrypt", { exact: true }).setInputFiles(
      inputs.map((input) => path.join(temporaryDirectory, `${input.filename}.pqc`))
    );
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review decryption", exact: true }).click();
    await page.getByRole("button", { name: "Decrypt batch", exact: true }).click();

    const decryptedResults = page.getByRole("list", { name: "File decryption results", exact: true });
    for (const input of inputs) {
      await decryptedResults.getByRole("button", { name: `Download ${input.filename}`, exact: true })
        .waitFor({ state: "visible" });
    }
    assert.equal(downloads.length, inputs.length, "Batch decryption must wait for explicit per-file downloads.");

    for (const [index, input] of inputs.entries()) {
      const decryptedPath = path.join(temporaryDirectory, `${input.filename}.decrypted`);
      await downloadFromButton(page, `Download ${input.filename}`, decryptedPath);
      assert.equal(downloads.length, inputs.length + index + 1, "Each batch decryption download button must download exactly one result.");
      assert.deepEqual(await readFile(decryptedPath), input.bytes, `The batch round trip changed ${input.filename}.`);
    }
    await page.getByRole("button", { name: "Clear batch", exact: true }).click();
    assert.equal(await page.getByRole("list", { name: "File decryption results", exact: true }).count(), 0);
  } finally {
    page.off("download", recordDownload);
  }
}

async function runPasswordChange(page, temporaryDirectory, privateKeyPath, encryptedPath) {
  const updatedKeyPath = path.join(temporaryDirectory, "updated-private.pem");
  const decryptedPath = path.join(temporaryDirectory, "updated-key-decrypted.txt");
  const downloads = [];
  const recordDownload = (download) => downloads.push(download);
  page.on("download", recordDownload);
  try {
    await openKeyTool(page, "Change password");
    await page.getByRole("heading", { name: "Change private key password", exact: true }).waitFor();
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Current password", { exact: true }).fill(password);
    await page.getByLabel("New password", { exact: true }).fill(updatedPassword);
    await page.getByLabel("Confirm new password", { exact: true }).fill(updatedPassword);
    await page.getByRole("button", { name: "Change key password", exact: true }).click();
    await page.getByRole("button", { name: "Download updated private key", exact: true }).waitFor({ state: "visible" });
    assert.equal(downloads.length, 0, "The updated private key must wait for an explicit download.");
    await downloadFromButton(page, "Download updated private key", updatedKeyPath);
    assert.equal(downloads.length, 1, "The updated key download button must download exactly one key.");
    await page.getByRole("button", { name: "Clear updated key", exact: true }).click();
    assert.equal(await page.getByRole("button", { name: "Download updated private key", exact: true }).count(), 0);
  } finally {
    page.off("download", recordDownload);
  }

  await decryptFromUi(page, encryptedPath, updatedKeyPath, decryptedPath, updatedPassword);
  assert.deepEqual(await readFile(decryptedPath), inputBytes, "The updated private key changed the decrypted bytes.");

  downloads.length = 0;
  page.on("download", recordDownload);
  try {
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review decryption", exact: true }).click();
    await page.getByRole("button", { name: "Decrypt file", exact: true }).click();
    await page.getByText("The file could not be authenticated. Check the encrypted file, private key, and password.", { exact: true })
      .waitFor({ state: "visible" });
    assert.equal(downloads.length, 0, "The original password must not decrypt with the updated private key.");
  } finally {
    page.off("download", recordDownload);
  }
}

async function runPublicKeyRecovery(page, temporaryDirectory, publicKeyPath, privateKeyPath) {
  const recoveredPath = path.join(temporaryDirectory, "recovered-public.pem");
  const downloads = [];
  const recordDownload = (download) => downloads.push(download);
  page.on("download", recordDownload);
  try {
    await openKeyTool(page, "Recover public key");
    await page.getByRole("heading", { name: "Recover public key", exact: true }).waitFor();
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByLabel("Public key to compare (optional)", { exact: true }).setInputFiles(publicKeyPath);
    await page.getByRole("main").getByRole("button", { name: "Recover public key", exact: true }).click();
    await page.getByRole("button", { name: "Download public key", exact: true }).waitFor({ state: "visible" });
    await page.getByText("The supplied public key matches this private key.", { exact: true }).waitFor({ state: "visible" });
    assert.equal(downloads.length, 0, "The recovered public key must wait for an explicit download.");
    await downloadFromButton(page, "Download public key", recoveredPath);
    assert.equal(downloads.length, 1, "The public key download button must download exactly one key.");
    assert.deepEqual(await readFile(recoveredPath), await readFile(publicKeyPath), "The recovered public key differs from the generated public key.");
    await page.getByRole("button", { name: "Clear result", exact: true }).click();
    assert.equal(await page.getByRole("button", { name: "Download public key", exact: true }).count(), 0);
  } finally {
    page.off("download", recordDownload);
  }
}

async function runFileVerification(page, temporaryDirectory, privateKeyPath, encryptedPath) {
  const encryptedBytes = await readFile(encryptedPath);
  const tamperedBytes = Buffer.from(encryptedBytes);
  tamperedBytes[tamperedBytes.length - 1] ^= 1;
  const tamperedPath = path.join(temporaryDirectory, "tampered.pqc");
  await writeFile(tamperedPath, tamperedBytes);

  const downloads = [];
  const recordDownload = (download) => downloads.push(download);
  const apiResponse = (pathname) => page.waitForResponse((response) =>
    new URL(response.url()).pathname === pathname && response.request().method() === "POST"
  );
  page.on("download", recordDownload);
  try {
    await openWorkflow(page, "Verify");
    await page.getByRole("heading", { name: "Inspect and verify a file", exact: true }).waitFor();
    const inspectionResponse = apiResponse("/api/files/inspect");
    await page.getByLabel("Encrypted file", { exact: true }).setInputFiles(encryptedPath);
    const inspection = await (await inspectionResponse).json();
    assert.equal(inspection.ok, true, "Selecting a file must inspect its metadata automatically.");
    assert.equal(inspection.authenticated, false, "Metadata inspection must not claim file authentication.");
    assert.equal(inspection.metadata.totalBytes, encryptedBytes.length);
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review verification", exact: true }).click();
    const verificationResponse = apiResponse("/api/files/verify");
    await page.getByRole("main").getByRole("button", { name: "Verify file", exact: true }).click();
    const verification = await (await verificationResponse).json();
    assert.deepEqual(Object.keys(verification).sort(), ["bytesVerified", "formatVersion", "kem", "ok", "publicKeyFingerprint", "verified"],
      "Verification must return only an authentication report, never plaintext.");
    assert.equal(verification.ok, true);
    assert.equal(verification.verified, true);
    assert.equal(verification.bytesVerified, inputBytes.length);
    await page.getByText("File authenticated", { exact: true }).waitFor({ state: "visible" });
    await page.getByText(`${inputBytes.length.toLocaleString()} bytes authenticated.`, { exact: true }).waitFor({ state: "visible" });
    assert.equal(downloads.length, 0, "File verification must not start a plaintext download.");
    assert.equal((await page.getByRole("main").innerText()).includes(inputBytes.toString("utf8")), false,
      "File verification must not display the authenticated plaintext.");

    const tamperedInspectionResponse = apiResponse("/api/files/inspect");
    await page.getByLabel("Encrypted file", { exact: true }).setInputFiles(tamperedPath);
    const tamperedInspection = await (await tamperedInspectionResponse).json();
    assert.equal(tamperedInspection.ok, true, "Ciphertext tampering must still allow structural metadata inspection.");
    assert.equal(tamperedInspection.authenticated, false);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review verification", exact: true }).click();
    const rejectedVerificationResponse = apiResponse("/api/files/verify");
    await page.getByRole("main").getByRole("button", { name: "Verify file", exact: true }).click();
    const rejectedResponse = await rejectedVerificationResponse;
    assert.equal(rejectedResponse.status(), 400);
    const rejection = await rejectedResponse.json();
    assert.equal(rejection.ok, false);
    assert.equal(rejection.error_code, "verification_failed");
    await page.getByRole("main").getByRole("alert").waitFor({ state: "visible" });
    assert.equal(await page.getByText("File authenticated", { exact: true }).count(), 0);
    assert.equal(downloads.length, 0, "A tampered file must not start a plaintext download.");
    assert.equal((await page.getByRole("main").innerText()).includes(inputBytes.toString("utf8")), false);
  } finally {
    page.off("download", recordDownload);
  }
}

async function runBatchVerification(page, temporaryDirectory, privateKeyPath, encryptedPath, fingerprint) {
  checkStage = "batch verification: fixture preparation";
  const encrypted = await readFile(encryptedPath);
  const tampered = Buffer.from(encrypted);
  tampered[tampered.length - 1] ^= 1;
  const tamperedPath = path.join(temporaryDirectory, "batch-tampered.pqc");
  const finalPath = path.join(temporaryDirectory, "batch-final.pqc");
  await writeFile(tamperedPath, tampered);
  await writeFile(finalPath, encrypted);
  const downloads = [];
  const requests = [];
  const onDownload = (download) => downloads.push(download);
  const onRequest = (request) => {
    if (new URL(request.url()).pathname === "/api/files/verify") requests.push(request);
  };
  page.on("download", onDownload);
  page.on("request", onRequest);
  try {
    checkStage = "batch verification: selection and submission";
    await openWorkflow(page, "Verify", "Batch");
    await page.getByRole("heading", { name: "Verify multiple files", exact: true }).waitFor();
    await page.getByLabel("Files to verify", { exact: true }).setInputFiles([encryptedPath, tamperedPath, finalPath]);
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review verification", exact: true }).click();
    assert.equal(requests.length, 0, "Review must not submit verification requests.");
    await page.getByRole("button", { name: "Verify batch", exact: true }).click();
    checkStage = "batch verification: completed results";
    await page.getByText("3 of 3 files processed · 2 authenticated · 1 failed · 0 cancelled", { exact: true }).waitFor();
    assert.equal(await page.getByLabel("Private key password", { exact: true }).inputValue(), "");
    assert.equal(downloads.length, 0, "Batch verification must not automatically download a report or plaintext.");
    assert.equal(requests.length, 3, "Each selected file must be verified exactly once, including after a failure.");
    assert.equal((await page.getByRole("main").innerText()).includes(inputBytes.toString("utf8")), false);
    await capture(page, "custom-web-batch-verification.png");
    await page.setViewportSize({ width: 390, height: 844 });
    await capture(page, "custom-web-mobile-batch-verification.png");
    await page.setViewportSize({ width: 1440, height: 900 });

    checkStage = "batch verification: explicit report download";
    const reportPath = path.join(temporaryDirectory, "verification-report.json");
    await downloadFromButton(page, "Download verification report", reportPath);
    checkStage = "batch verification: report contents";
    const reportText = await readFile(reportPath, "utf8");
    const report = JSON.parse(reportText);
    assert.equal(report.schemaVersion, 1);
    assert.equal(report.reportType, "batch-file-verification");
    assert.match(report.notice, /Unsigned local report/);
    assert.deepEqual(report.totals, { files: 3, authenticated: 2, failed: 1, cancelled: 0 });
    assert.deepEqual(report.files.map((file) => file.status), ["authenticated", "failed", "authenticated"]);
    for (const file of [report.files[0], report.files[2]]) {
      assert.equal(file.verification.bytesVerified, inputBytes.length);
      assert.equal(file.verification.publicKeyFingerprint, fingerprint);
    }
    assert.equal(report.files[1].verification, undefined);
    assert.equal(reportText.includes(password), false);
    assert.equal(reportText.includes(inputBytes.toString("utf8")), false);
    assert.equal(reportText.includes("PRIVATE KEY"), false);
    assert.equal(downloads.length, 1, "Only the requested metadata report may be downloaded.");
    checkStage = "batch verification: clear results";
    await page.getByRole("button", { name: "Clear batch", exact: true }).click();
    assert.equal(await page.getByRole("region", { name: "Batch verification results", exact: true }).count(), 0);
  } finally {
    page.off("download", onDownload);
    page.off("request", onRequest);
  }
}

async function downloadLargeResult(page, destination) {
  const context = page.context();
  const watchedPages = new Set();
  let acceptDownload;
  let rejectDownload;
  const received = new Promise((resolve, reject) => { acceptDownload = resolve; rejectDownload = reject; });
  const timer = setTimeout(() => rejectDownload(new Error("The large-file attachment did not download.")), 30000);
  const onDownload = (download) => acceptDownload(download);
  const watch = (candidate) => { watchedPages.add(candidate); candidate.on("download", onDownload); };
  context.pages().forEach(watch);
  context.on("page", watch);
  try {
    await page.getByRole("button", { name: "Download result", exact: true }).click();
    await saveDownload(await received, destination);
  } finally {
    clearTimeout(timer);
    context.off("page", watch);
    for (const candidate of watchedPages) candidate.off("download", onDownload);
  }
}

async function assertRecoveryStorage(page, identifier) {
  if (identifier !== null) assert.match(identifier, /^[0-9a-f]{32}$/);
  const storage = await page.evaluate(() => ({
    session: Object.entries(sessionStorage),
    local: Object.entries(localStorage)
  }));
  assert.deepEqual(storage.session, identifier === null ? [] : [[LARGE_FILE_RECOVERY_KEY, identifier]],
    "Recovery must store only the canonical job ID in this tab's session storage.");
  assert.deepEqual(storage.local, [], "Recovery must not persist data in local storage.");
}

async function reloadLargeFileJob(page, identifier, mode, result) {
  assert.match(identifier, /^[0-9a-f]{32}$/, "An opted-in job must have a recoverable identifier before reloading.");
  await assertRecoveryStorage(page, identifier);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Large files", exact: true }).waitFor();
  await result.waitFor();
  assert.equal(await page.getByLabel("Operation", { exact: true }).inputValue(), mode,
    "Recovery must restore the operation reported by the server.");
  assert.equal(await page.locator('input[type="password"], input[type="file"]').evaluateAll((inputs) =>
    inputs.every((input) => input.type === "file" ? input.files.length === 0 : input.value === "")
  ), true, "A reload must not restore passwords or selected files.");
  await assertRecoveryStorage(page, identifier);
}

async function clearLargeFileJob(page) {
  await page.getByRole("button", { name: "Clear temporary files", exact: true }).click();
  await page.getByRole("region", { name: "Large file job status", exact: true }).waitFor({ state: "hidden" });
  await assertRecoveryStorage(page, null);
  const choice = page.getByRole("checkbox", { name: "Keep this job available after refresh", exact: true });
  assert.equal(await choice.isChecked(), false, "A new job must require a fresh recovery opt-in.");
}

async function runLargeFileRoundTrip(page, temporaryDirectory, publicKeyPath, privateKeyPath, fingerprint) {
  const plaintext = Buffer.alloc(2 * 1024 * 1024 + 17);
  for (let index = 0; index < plaintext.length; index += 1) plaintext[index] = index % 251;
  const inputPath = path.join(temporaryDirectory, "large-input.bin");
  const encryptedPath = path.join(temporaryDirectory, "large-input.bin.pqc");
  const decryptedPath = path.join(temporaryDirectory, "large-output.bin");
  await writeFile(inputPath, plaintext);
  const responses = [];
  const onResponse = (response) => {
    if (/\/api\/jobs\/[^/]+\/download$/.test(new URL(response.url()).pathname)) responses.push(response);
  };
  const dialogs = [];
  const onDialog = (dialog) => {
    dialogs.push(dialog.type());
    void dialog.accept();
  };
  const recoveryChoice = page.getByRole("checkbox", { name: "Keep this job available after refresh", exact: true });
  const resultButton = page.getByRole("button", { name: "Download result", exact: true });
  const readJobId = () => page.evaluate((key) => sessionStorage.getItem(key), LARGE_FILE_RECOVERY_KEY);
  page.context().on("response", onResponse);
  page.on("dialog", onDialog);
  try {
    await openWorkflow(page, "Encrypt", "Large file");
    await page.getByRole("heading", { name: "Large files", exact: true }).waitFor();
    assert.equal(await recoveryChoice.isChecked(), false, "Recovery must default to off.");
    await assertRecoveryStorage(page, null);
    await recoveryChoice.check();
    await page.getByLabel("File to encrypt", { exact: true }).setInputFiles(inputPath);
    await page.getByLabel("Recipient public key", { exact: true }).setInputFiles(publicKeyPath);
    await selectExpectedRecipient(page, fingerprint, "Review encryption");
    await page.getByRole("button", { name: "Review encryption", exact: true }).click();
    await page.getByRole("button", { name: "Encrypt large file", exact: true }).click();
    await resultButton.waitFor();
    const encryptedJobId = await readJobId();
    await reloadLargeFileJob(page, encryptedJobId, "encrypt", resultButton);
    await openKeyTool(page, "Inspect key");
    await page.getByRole("heading", { name: "Inspect a key", exact: true }).waitFor();
    await assertRecoveryStorage(page, encryptedJobId);
    await openWorkflow(page, "Encrypt", "Large file");
    await resultButton.waitFor();
    await assertRecoveryStorage(page, encryptedJobId);
    await capture(page, "custom-web-large-file-result.png");
    assert.equal(responses.length, 0, "Large-file encryption must wait for an explicit download.");
    await downloadLargeResult(page, encryptedPath);
    await page.getByText("Download requested. The browser controls whether it finishes.", { exact: true }).waitFor();
    await clearLargeFileJob(page);

    await page.getByLabel("Operation", { exact: true }).selectOption("decrypt");
    await recoveryChoice.check();
    await page.getByLabel("Encrypted file", { exact: true }).setInputFiles(encryptedPath);
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    const acceptedDecryption = page.waitForResponse((response) =>
      /\/api\/jobs\/[0-9a-f]{32}\/start$/.test(new URL(response.url()).pathname) && response.request().method() === "POST"
    );
    await page.getByRole("button", { name: "Review decryption", exact: true }).click();
    await page.getByRole("button", { name: "Decrypt large file", exact: true }).click();
    assert.equal(await page.getByLabel("Private key password", { exact: true }).inputValue(), "");
    const acceptedResponse = await acceptedDecryption;
    assert.equal(acceptedResponse.ok(), true);
    const acceptedJob = (await acceptedResponse.json()).job;
    assert.equal(acceptedJob.state, "running", "The real service must accept decryption before the reload.");
    assert.equal(acceptedJob.id, await readJobId());
    // Reload after real server acceptance; the native worker may finish before the
    // new document mounts. Both running and completed jobs must be recoverable.
    await reloadLargeFileJob(page, acceptedJob.id, "decrypt", resultButton);
    assert.equal(responses.length, 1, "Large-file decryption must wait for an explicit download.");
    await downloadLargeResult(page, decryptedPath);
    assert.deepEqual(await readFile(decryptedPath), plaintext, "The large-file browser round trip changed the plaintext.");
    await clearLargeFileJob(page);

    await page.getByLabel("Operation", { exact: true }).selectOption("verify");
    await recoveryChoice.check();
    await page.getByLabel("Encrypted file", { exact: true }).setInputFiles(encryptedPath);
    await page.getByLabel("Private key", { exact: true }).setInputFiles(privateKeyPath);
    await page.getByLabel("Private key password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Review verification", exact: true }).click();
    await page.getByRole("button", { name: "Verify large file", exact: true }).click();
    const verifiedResult = page.getByText("File authenticated", { exact: true });
    await verifiedResult.waitFor();
    await reloadLargeFileJob(page, await readJobId(), "verify", verifiedResult);
    const verificationReport = page.getByRole("status").filter({ has: verifiedResult });
    assert.equal((await verificationReport.innerText()).includes(`${plaintext.length.toLocaleString()} bytes authenticated.`), true,
      "The recovered verification report must authenticate the complete file.");
    assert.equal(await page.getByRole("button", { name: "Download result", exact: true }).count(), 0);
    assert.equal(responses.length, 2, "Large-file verification must not download plaintext.");
    for (const response of responses) {
      assert.equal(response.status(), 200, "The authenticated large-file download must succeed.");
      assert.equal(response.request().method(), "POST");
      const headers = await response.request().allHeaders();
      assert.equal(headers.origin, new URL(baseUrl).origin, "Attachment navigation must preserve the trusted Origin.");
    }
    assert.deepEqual(dialogs, [], "Opt-in recovery must allow reloads and workflow navigation without cleanup prompts.");
    await clearLargeFileJob(page);
  } finally {
    page.context().off("response", onResponse);
    page.off("dialog", onDialog);
  }
}

async function run() {
  let temporaryDirectory;
  let browser;

  try {
    temporaryDirectory = await mkdtemp(path.join(os.tmpdir(), "quantum-encryptor-native-ui-"));
    const inputPath = path.join(temporaryDirectory, "project-notes.txt");
    const publicKeyPath = path.join(temporaryDirectory, "recipient-public.pem");
    const privateKeyPath = path.join(temporaryDirectory, "private.pem");
    const encryptedPath = path.join(temporaryDirectory, "input_encrypted.pqc");
    const decryptedPath = path.join(temporaryDirectory, "input_decrypted.txt");
    await writeFile(inputPath, inputBytes);

    browser = await chromium.launch({ headless: true, executablePath: process.env.UI_BROWSER_EXECUTABLE });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const pageErrors = [];
    const consoleErrors = [];
    page.on("pageerror", (error) => { pageErrors.push(error.name); });
    page.on("console", (message) => {
      if (!["error", "warning"].includes(message.type())) return;
      // The smoke flow deliberately submits mismatched fingerprints, a wrong
      // password, and damaged ciphertext. Their checked 400 responses are expected.
      if (message.type() === "error" && message.text().startsWith("Failed to load resource: the server responded with a status of 400") &&
          /\/api\/files\/(encrypt|decrypt|verify)$/.test(message.location().url)) return;
      consoleErrors.push(message.text());
    });
    const encryptionRequests = [];
    await page.exposeFunction("recordRecipientCheck", (request) => { encryptionRequests.push(request); });
    // Chromium may omit file-backed multipart bodies from request events. Observe
    // only the public comparison field, forwarding every fetch unchanged.
    await page.addInitScript(() => {
      const originalFetch = window.fetch;
      window.fetch = function (input, init) {
        const pathname = new URL(input instanceof Request ? input.url : input, location.href).pathname;
        if (init?.method === "POST" && init.body instanceof FormData &&
          (pathname === "/api/files/encrypt" || /^\/api\/jobs\/[^/]+\/start$/.test(pathname))) {
          void window.recordRecipientCheck({ pathname, expected: init.body.getAll("expected_recipient_fingerprint") });
        }
        return originalFetch.call(this, input, init);
      };
    });

    await page.goto(baseUrl, { waitUntil: "networkidle" });
    assert.equal(page.url(), new URL(baseUrl).href);
    assert.equal(await page.title(), "Quantum Encryptor");
    await page.getByRole("heading", { name: "Encrypt a file" }).waitFor();

    const health = await page.evaluate(async () => {
      const response = await fetch("/api/health", { credentials: "same-origin" });
      if (!response.ok) return null;
      return response.json();
    });
    assertReadyHealth(health);
    assert.equal(health.supportsRecipientFingerprint, true, "The backend must enforce expected recipient fingerprints.");
    await page.getByText("Ready", { exact: true }).first().waitFor({ state: "visible" });

    const fingerprint = await generatePair(page, publicKeyPath, privateKeyPath);
    await checkServerRecipientGuard(page, publicKeyPath, fingerprint);

    await openWorkflow(page, "Encrypt");
    await page.getByRole("heading", { name: "Encrypt a file" }).waitFor();
    await page.getByLabel("File to encrypt").setInputFiles(inputPath);
    await page.getByLabel("Recipient public key").setInputFiles(publicKeyPath);
    await page.getByText("Compatible public key", { exact: true }).waitFor({ state: "visible" });
    await selectExpectedRecipient(page, fingerprint, "Review encryption");
    await capture(page, "custom-web-encrypt-workflow.png");
    await page.getByRole("button", { name: "Review encryption", exact: true }).click();
    const encryptedDownload = page.waitForEvent("download");
    await page.getByRole("button", { name: "Encrypt file" }).click();
    await saveDownload(await encryptedDownload, encryptedPath);
    await page.getByText("File encrypted", { exact: true }).waitFor({ state: "visible" });

    await decryptFromUi(page, encryptedPath, privateKeyPath, decryptedPath);
    assert.deepEqual(await readFile(decryptedPath), inputBytes, "The native browser round trip returned different bytes.");

    checkStage = "batch encryption and decryption";
    await runBatchRoundTrips(page, temporaryDirectory, publicKeyPath, privateKeyPath, fingerprint);
    checkStage = "private key password change";
    await runPasswordChange(page, temporaryDirectory, privateKeyPath, encryptedPath);
    checkStage = "public key recovery";
    await runPublicKeyRecovery(page, temporaryDirectory, publicKeyPath, privateKeyPath);
    checkStage = "single file verification";
    await runFileVerification(page, temporaryDirectory, privateKeyPath, encryptedPath);
    await runBatchVerification(page, temporaryDirectory, privateKeyPath, encryptedPath, fingerprint);
    checkStage = "large-file jobs and refresh recovery";
    assert.equal(health.largeFiles?.available, true, "Large-file jobs must be available for the native browser checks.");
    await runLargeFileRoundTrip(page, temporaryDirectory, publicKeyPath, privateKeyPath, fingerprint);
    checkStage = "multi-recipient encryption and independent decryption";
    const secondFingerprint = await runMultiRecipientRoundTrip(
      page, temporaryDirectory, inputPath, publicKeyPath, privateKeyPath, fingerprint
    );
    checkStage = "recipient request assertions";
    assert.deepEqual(encryptionRequests.filter(({ pathname }) => pathname === "/api/files/encrypt")
      .map(({ expected }) => expected), [[fingerprint], [fingerprint], [fingerprint], [fingerprint, secondFingerprint]],
      "Each request must carry its ordered recipient fingerprints.");
    assert.deepEqual(encryptionRequests.filter(({ pathname }) => pathname.endsWith("/start"))
      .map(({ expected }) => expected), [[fingerprint], [], []],
      "Only the encrypt-mode large-file start must carry the expected recipient.");
    await openKeyTool(page, "Inspect key");
    await page.getByRole("heading", { name: "Inspect a key", exact: true }).waitFor();
    await page.getByLabel("Key file", { exact: true }).setInputFiles(publicKeyPath);
    await page.getByRole("region", { name: "Key inspection result" }).waitFor();
    await page.getByRole("main").getByText("Technical details", { exact: true }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    await capture(page, "custom-web-mobile-inspect.png");
    checkStage = "browser error assertions";
    assert.deepEqual(pageErrors, [], "Native workflows and reload recovery must not raise uncaught browser errors.");
    assert.deepEqual(consoleErrors, [], "The workflows must not log unexpected browser errors or warnings.");
    console.log("Native browser recipient verification, single and multi-recipient encryption/decryption, key password change, public-key recovery, single and batch verification, and large-file refresh recovery checks passed.");
  } finally {
    try {
      await browser?.close();
    } finally {
      if (temporaryDirectory) await rm(temporaryDirectory, { recursive: true, force: true });
    }
  }
}

try {
  await run();
} catch (error) {
  // Assertion messages and Playwright call logs can contain input values. Report
  // only our fixed stage labels and numeric source location, never the raw error.
  const location = /ui_native_smoke\.mjs:(\d+):(\d+)/.exec(error instanceof Error ? error.stack ?? "" : "");
  const source = location ? ` (ui_native_smoke.mjs:${location[1]}:${location[2]})` : "";
  console.error(`Native browser check failed during ${checkStage}${source}.`);
  process.exitCode = 1;
}
