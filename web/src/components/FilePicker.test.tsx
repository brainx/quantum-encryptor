import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { FilePicker } from "./FilePicker";

describe("file selection summaries", () => {
  it.each(["file", "large"] as const)("keeps the selection and limits readable while the %s picker is disabled", kind => {
    const onFile = vi.fn();
    const props = { kind, id: "payload", label: "File to encrypt", hint: "Up to 5 B", onFile };
    const { rerender } = render(<FilePicker {...props} file={null} />);
    const input = screen.getByLabelText(props.label);
    expect(input).toHaveAccessibleDescription("Drop a file here Up to 5 B");
    expect(screen.getByText("Choose file")).toBeVisible();

    rerender(<FilePicker {...props} file={new File(["abc"], "notes.txt")} disabled />);
    expect(input).toHaveAccessibleDescription("notes.txt 3 B · Up to 5 B");
    fireEvent.drop(input.closest("label")!, { dataTransfer: { files: [new File(["def"], "other.txt")] } });
    expect(onFile).not.toHaveBeenCalled();
  });

  it("announces batch validation errors alongside the preserved selection and limits", () => {
    render(<FilePicker kind="batch" files={[new File(["a"], "a.pqc")]} onFiles={vi.fn()} label="Files to verify"
      id="batch-verify-files" feedbackId="batch-verify" error="Too many files." hint="Up to 25 files." />);
    const input = screen.getByLabelText("Files to verify");
    expect(input).toHaveAttribute("multiple");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("1 file · 1 B Up to 25 files. Too many files.");
    expect(screen.getByText("Add files")).toBeVisible();
  });
});
