export function suggestedEncryptedName(file: File | null): string {
  if (!file) return "encrypted-file.pqc";
  const dot = file.name.lastIndexOf(".");
  const stem = dot > 0 ? file.name.slice(0, dot) : file.name || "file";
  return `${stem}_encrypted.pqc`;
}

export function suggestedDecryptedName(file: Pick<File, "name"> | null): string {
  if (!file) return "decrypted.bin";
  const name = file.name;
  if (name === ".pqc") return "decrypted.bin";
  if (name.endsWith("_encrypted.pqc")) {
    return name.slice(0, -"_encrypted.pqc".length) || "decrypted.bin";
  }
  if (name.endsWith(".pqc")) return `${name.slice(0, -".pqc".length)}_decrypted.bin`;
  const dot = name.lastIndexOf(".");
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const suffix = dot > 0 ? name.slice(dot) : "";
  if (stem.endsWith("_encrypted")) return `${stem.slice(0, -"_encrypted".length) || "decrypted"}${suffix}`;
  if (suffix) return `${stem}_decrypted${suffix}`;
  return `${name}_decrypted.bin`;
}
