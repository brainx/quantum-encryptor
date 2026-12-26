import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { useRecipients } from "../hooks/useRecipients";
import { formatBytes } from "../lib/format";
import { ActionButton } from "./ActionButton";
import { Icon } from "./Icon";
import styles from "./ReviewForm.module.css";

type ReviewProps = {
  files: readonly File[];
  batch?: boolean;
} & (
  | {
      operation: "encryption";
      outputs: readonly string[];
      recipients: ReturnType<typeof useRecipients>["rows"];
      version?: number;
    }
  | { operation: "decryption"; outputs: readonly string[]; privateKey: File | null }
  | { operation: "verification"; privateKey: File | null }
);

type ReviewFormProps = ReviewProps & {
  className: string;
  children: ReactNode;
  ready: boolean;
  busy?: boolean;
  hasResults?: boolean;
  large?: boolean;
  extraNote?: string;
  onConfirm: () => void;
};

const actions = {
  encryption: {
    verb: "Encrypt", icon: "lock", busy: "Encrypting locally",
    description: "Each recipient can open every selected file independently.",
    note: "Removing a recipient later won’t revoke access to an existing copy."
  },
  decryption: {
    verb: "Decrypt", icon: "unlock", busy: "Decrypting locally",
    description: "Each file must authenticate with the selected private key before you can download it.",
    note: "Anyone with access to a decrypted copy can read it."
  },
  verification: {
    verb: "Verify", icon: "verify", busy: "Verifying file",
    description: "Check each file with the selected private key. No decrypted file will be downloaded.",
    note: "A successful check does not identify the sender."
  }
} as const;

function ReviewSummary(props: ReviewProps) {
  const { files, operation } = props;
  return (
    <>
      <div>
        <h2>{operation === "verification" ? "Files to check" : "Output"}
          <span>{files.length} {files.length === 1 ? "file" : "files"}</span>
        </h2>
        <ul className={styles.list}>
          {files.map((file, index) => (
            <li key={index}>
              <Icon name={actions[operation].icon} />
              <div>
                <bdi>{operation === "verification" ? file.name : props.outputs[index]}</bdi>
                <small>
                  {operation !== "verification" && <>From <bdi>{file.name}</bdi> · </>}
                  {formatBytes(file.size)}
                  {operation === "encryption" && props.version && <> · v{props.version}</>}
                </small>
              </div>
            </li>
          ))}
        </ul>
      </div>
      {operation === "encryption" ? (
        <div>
          <h2>Recipients <span>{props.recipients.length}</span></h2>
          <ul className={styles.list}>
            {props.recipients.map(({ id, savedName, file, fingerprint }) => (
              <li key={id}>
                <Icon name="keys" />
                <div>
                  {savedName && <><bdi>{savedName}</bdi> · </>}<bdi>{file?.name}</bdi>
                  <code>{fingerprint}</code>
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div>
          <h2>Private key</h2>
          <ul className={styles.list}>
            <li><Icon name="keys" /><bdi>{props.privateKey?.name}</bdi></li>
          </ul>
        </div>
      )}
      {operation === "verification" && (
        <p>Results appear here after verification.{props.batch && " You can also save a JSON report."}</p>
      )}
    </>
  );
}

export function ReviewForm(props: ReviewFormProps) {
  const { operation, busy, ready, hasResults, onConfirm } = props;
  const [reviewing, setReviewing] = useState(false);
  const titleId = useId();
  const form = useRef<HTMLFormElement>(null);
  const restoreFocus = useRef(false);
  const action = actions[operation];
  const canProceed = ready && !busy && !hasResults;

  useLayoutEffect(() => {
    if (reviewing && !canProceed) setReviewing(false);
    if (!reviewing && restoreFocus.current) {
      restoreFocus.current = false;
      form.current?.querySelector<HTMLButtonElement>("button[type=submit]")?.focus();
    }
  }, [reviewing, canProceed]);

  function edit() {
    restoreFocus.current = true;
    setReviewing(false);
  }

  return (
    <>
      <form ref={form} className={props.className} hidden={reviewing} inert={reviewing}
        onChangeCapture={reviewing ? edit : undefined}
        onSubmit={(event) => {
          event.preventDefault();
          if (!reviewing && canProceed) setReviewing(true);
        }}>
        {props.children}
        {!hasResults && (
          <ActionButton type="submit" busy={busy} busyLabel={action.busy} disabled={!canProceed || reviewing}>
            Review {operation}<Icon name="arrow" />
          </ActionButton>
        )}
      </form>
      {reviewing && (
        <section className={styles.review} data-review={operation} aria-labelledby={titleId}>
          <button type="button" className={styles.edit} onClick={edit} autoFocus>
            <Icon name="back" /> Edit selection
          </button>
          <header>
            <h1 id={titleId}>Review {operation}</h1>
            <p>{action.description}</p>
          </header>
          <ReviewSummary {...props} />
          <p>{action.note}</p>
          {props.extraNote && <p>{props.extraNote}</p>}
          <button type="button" data-confirm={operation} disabled={!canProceed} onClick={() => {
            if (!canProceed) return;
            setReviewing(false);
            onConfirm();
          }}>
            {action.verb} {props.large ? "large file" : props.batch ? "batch" : "file"}<Icon name={action.icon} />
          </button>
        </section>
      )}
    </>
  );
}
