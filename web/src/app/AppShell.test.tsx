import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { READY_HEALTH } from "../test/fixtures";
import { AppShell } from "./AppShell";

it("exposes semantic navigation and changes workflows", async () => {
  const user = userEvent.setup();
  const onNavigate = vi.fn();

  render(
    <AppShell activeView="encrypt" health={READY_HEALTH} onNavigate={onNavigate}>
      <h1>Encrypt a file</h1>
    </AppShell>
  );

  expect(screen.getByRole("navigation", { name: "Workflows" })).toBeVisible();
  expect(screen.getByRole("button", { name: "Encrypt" })).toHaveAttribute("aria-current", "page");

  await user.click(screen.getByRole("button", { name: "Decrypt" }));

  expect(onNavigate).toHaveBeenCalledWith("decrypt");
  expect(screen.getByText("Local engine")).toBeVisible();
});

it("keeps a supplied availability reason in capability details", async () => {
  const user = userEvent.setup();
  const health = {
    ...READY_HEALTH,
    capabilities: {
      ...READY_HEALTH.capabilities,
      encrypt: {
        available: true,
        reason: "Uses the device-bound crypto provider."
      }
    }
  };

  render(
    <AppShell activeView="encrypt" health={health} onNavigate={() => undefined}>
      <h1>Encrypt a file</h1>
    </AppShell>
  );

  await user.click(screen.getByText("Capability details"));
  expect(screen.getByText("Uses the device-bound crypto provider.")).toBeVisible();
});

it("opens navigation before the main content and restores focus on Escape or selection", async () => {
  const user = userEvent.setup();
  const onNavigate = vi.fn();
  render(
    <AppShell activeView="batch-encrypt" health={READY_HEALTH} onNavigate={onNavigate}>
      <h1>Encrypt multiple files</h1>
    </AppShell>
  );

  const toggle = screen.getByRole("button", { name: "Open navigation" });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  await user.click(toggle);
  const navigation = screen.getByRole("navigation", { name: "Workflows" });
  const main = screen.getByRole("main");

  expect(toggle).toHaveAttribute("aria-expanded", "true");
  expect(navigation.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await user.tab();
  expect(screen.getByRole("button", { name: "Encrypt" })).toHaveFocus();
  await user.keyboard("{Escape}");
  expect(toggle).toHaveFocus();
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(onNavigate).not.toHaveBeenCalled();

  await user.click(toggle);
  await user.click(screen.getByRole("button", { name: "Encrypt" }));
  expect(toggle).toHaveFocus();
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(onNavigate).not.toHaveBeenCalled();

  await user.click(toggle);
  await user.click(screen.getByRole("button", { name: "Recipients" }));
  expect(onNavigate).toHaveBeenCalledWith("recipients");
  expect(toggle).toHaveFocus();
  expect(toggle).toHaveAttribute("aria-expanded", "false");
});
