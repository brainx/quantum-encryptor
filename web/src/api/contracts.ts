export type CapabilityName = "inspect" | "generate" | "encrypt" | "decrypt";

export const MAX_RECIPIENTS = 16;
export const MULTI_RECIPIENT_FORMAT_VERSION = 5;

export type Capability = {
  available: boolean;
  reason: string;
};

export type Health = {
  ok: boolean;
  supportsKeyPasswordChange?: boolean;
  supportsPublicKeyRecovery?: boolean;
  supportsFileVerification?: boolean;
  supportsRecipientFingerprint?: boolean;
  maxRecipients?: number;
  multiRecipientFormatVersion?: number;
  largeFiles?: {
    available: boolean;
    maxPlaintextBytes: number;
    maxEncryptedBytes: number;
    resultTtlSeconds: number;
  };
  backendReady: boolean;
  backendMessage: string;
  capabilities: Record<CapabilityName, Capability>;
  formatVersion: number;
  kem: string;
  kemComponent: string;
  configuredKem: string;
  dem: string;
  maxFileBytes: number;
  maxEncryptedFileBytes: number;
  maxPemBytes: number;
  passwordPolicy: {
    minChars: number;
    minUniqueChars: number;
  };
};

type PublicKeyInfo = {
  kem: string;
  key_type: "public";
  public_key_fingerprint: string;
  private_key_encrypted?: never;
  private_key_format_version?: never;
  private_key_kdf?: never;
};

type PrivateKeyInfo = {
  kem: string;
  key_type: "private";
  public_key_fingerprint?: never;
  private_key_encrypted?: boolean;
  private_key_format_version?: number;
  private_key_kdf?: string;
};

export type KeyInspectResult = {
  ok: boolean;
  keyInfo: PublicKeyInfo | PrivateKeyInfo;
  display: Record<string, string>;
};

export type GeneratedKeys = {
  ok: boolean;
  kem: string;
  publicPem: string;
  privatePem: string;
  publicFilename: string;
  privateFilename: string;
  publicKeyFingerprint: string;
};

export type DownloadResult = {
  blob: Blob;
  filename: string;
};

export type ChangedPrivateKey = {
  ok: boolean;
  privatePem: string;
  privateFilename: string;
  kem: string;
  publicKeyFingerprint: string;
};

export type ChangeKeyPasswordOperation = (
  privateKey: File,
  currentPassword: string,
  newPassword: string,
  signal?: AbortSignal
) => Promise<ChangedPrivateKey>;

export type RecoveredPublicKey = {
  ok: boolean;
  publicPem: string;
  publicFilename: string;
  kem: string;
  publicKeyFingerprint: string;
  matchesSuppliedPublicKey: boolean | null;
};

export type RecoverPublicKeyOperation = (
  privateKey: File,
  password: string,
  publicKey: File | null,
  signal?: AbortSignal
) => Promise<RecoveredPublicKey>;

export type EncryptedFileInspection = {
  ok: boolean;
  authenticated: false;
  metadata: {
    formatVersion: number;
    recipientCount?: number;
    kem: string;
    headerBytes: number;
    kemCiphertextBytes: number;
    x25519CiphertextBytes: number;
    encryptedPayloadBytes: number;
    totalBytes: number;
  };
};

export type FileVerification = {
  ok: boolean;
  verified: true;
  kem: string;
  formatVersion: number;
  recipientCount?: number;
  bytesVerified: number;
  publicKeyFingerprint: string;
};

export type InspectEncryptedFileOperation = (file: File, signal?: AbortSignal) => Promise<EncryptedFileInspection>;
export type VerifyFileOperation = (
  file: File,
  privateKey: File,
  password: string,
  signal?: AbortSignal
) => Promise<FileVerification>;

export type InspectKeyOperation = (file: File, signal?: AbortSignal) => Promise<KeyInspectResult>;
export type GenerateKeysOperation = (password: string, signal?: AbortSignal) => Promise<GeneratedKeys>;
export type RecipientKey = { file: File; fingerprint: string };
export type EncryptionKeys = File | { recipients: readonly RecipientKey[] };
export type EncryptFileOperation = (
  file: File,
  publicKey: EncryptionKeys,
  outputFilename: string,
  signal?: AbortSignal,
  expectedRecipientFingerprint?: string
) => Promise<DownloadResult>;
export type DecryptFileOperation = (
  file: File,
  privateKey: File,
  password: string,
  outputFilename: string,
  signal?: AbortSignal
) => Promise<DownloadResult>;
