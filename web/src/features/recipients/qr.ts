type QrReader = {
  new (options: { formats: string[] }): { detect(image: Blob): Promise<{ rawValue: string }[]> };
  getSupportedFormats(): Promise<string[]>;
};

// QR images are local input only. Never follow URLs or ask for camera access.
export async function qrAvailable() {
  const { BarcodeDetector } = window as Window & { BarcodeDetector?: QrReader };
  if (!BarcodeDetector) return null;
  try {
    return (await BarcodeDetector.getSupportedFormats()).includes("qr_code") ? BarcodeDetector : null;
  } catch {
    return null;
  }
}

export async function readQr(reader: QrReader, image: File, maxBytes: number) {
  if (image.size > maxBytes || !["image/png", "image/jpeg"].includes(image.type)) return null;
  const codes = await new reader({ formats: ["qr_code"] }).detect(image);
  if (codes.length !== 1) return null;
  const payload = codes[0].rawValue.trim();
  if (!payload.startsWith("-----BEGIN PQC PUBLIC KEY-----") || !payload.endsWith("-----END PQC PUBLIC KEY-----")) return null;
  const pem = new File([payload], "qr-public.pem", { type: "application/x-pem-file" });
  return pem.size <= maxBytes ? pem : null;
}
