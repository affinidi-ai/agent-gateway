import type { Page } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";

const BASE_URL = process.env.AG_BASE_URL || "http://localhost:8080";

const controlKey = (algorithm?: string) => ({
  control_did: "did:webvh:QmScid:gw.example.com:vta-auth",
  rotation_days: 0,
  ...(algorithm
    ? { control_key_algorithm: algorithm, pqc_rotation_available: true }
    : {}),
});

const deployment = (algorithm?: string) => ({
  enabled: true,
  tier: "self-hosted",
  custody_claim: false,
  auto_provision_contexts: true,
  reserved_origins: [],
  control_did_method: "did_webvh",
  control_key: controlKey(algorithm),
});

const connection = (state: Record<string, unknown>) => ({
  id: "custom-1",
  name: "Custom VTA",
  enabled: true,
  transport: "https",
  endpoint: "http://127.0.0.1:8100",
  vta_did: "did:key:z6MkVta",
  default_context_id: "gateway",
  control_did: "did:webvh:QmScid:gw.example.com:vta-auth:custom-1",
  control_key_state: state,
  status: "connected",
  pairing: {
    state: "connected",
    pinned_vta_did: "did:key:z6MkVta",
    granted_role: "initiator",
    granted_contexts: ["gateway"],
    last_verified_at: "2026-01-01T00:00:00Z",
  },
  keys: {},
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
});

const serve = async (
  page: Page,
  state: Record<string, unknown>,
  algorithm?: string,
) => {
  await page.route(/\/api\/v1\/vta\/connections(\?.*)?$/, (route) =>
    route.fulfill({ json: [connection(state)] }),
  );
  await page.route(/\/api\/v1\/vta\/status(\?.*)?$/, (route) =>
    route.fulfill({ json: deployment(algorithm) }),
  );
};

const withoutKeyManagement = (page: Page) =>
  page.route("**/api/v1/permissions", async (route) => {
    const response = await route.fetch();
    const permissions = await response.json();
    await route.fulfill({
      response,
      json: { ...permissions, "key_management.edit": false },
    });
  });

const open = async (page: Page) => {
  await page.goto(`${BASE_URL}/connections?tab=trust-agents`);
  await expect(page.getByTestId("vta-row-control-key")).toBeVisible();
  await expect(page.getByTestId("vta-control-key-did")).toBeVisible();
};

const offered = {
  control_key_algorithm: "ed25519",
  pqc_rotation_available: true,
};

test.describe("Connections: rotate a classical control key to be PQC safe", () => {
  test("an Ed25519 control key is prompted on its row and on the control key card", async ({
    page,
  }) => {
    await serve(page, offered, "ed25519");
    await open(page);

    const rowPrompt = page.getByTestId("vta-row-pqc-rotate");
    await expect(rowPrompt).toHaveText("Rotate key to be PQC safe");
    await rowPrompt.click();
    await expect(page.getByTestId("vta-row-rotate-confirm-row")).toBeVisible();
    await expect(page).toHaveURL(/tab=trust-agents/);

    const cardPrompt = page.getByTestId("vta-control-key-pqc-rotate");
    await expect(cardPrompt).toHaveText("Rotate key to be PQC safe");
    await cardPrompt.click();
    await expect(page.getByTestId("vta-control-key-confirm")).toBeVisible();
    await expect(cardPrompt).toHaveCount(0);
  });

  test("confirming the row prompt rotates to ML-DSA-87", async ({ page }) => {
    await serve(page, offered, "ed25519");
    let sent: unknown = null;
    await page.route(
      /\/api\/v1\/vta\/connections\/custom-1\/control-key\/rotate$/,
      (route) => {
        sent = route.request().postDataJSON();
        return route.fulfill({ status: 200, json: {} });
      },
    );
    await open(page);

    await page.getByTestId("vta-row-pqc-rotate").click();
    await page.getByTestId("vta-row-rotate-confirm").click();
    await expect.poll(() => sent).toEqual({ algorithm: "mldsa87" });
  });

  test("nothing is prompted where the gateway cannot rotate to ML-DSA-87 now", async ({
    page,
  }) => {
    await serve(page, {
      control_key_algorithm: "ed25519",
      pqc_rotation_available: false,
    });
    await open(page);

    await expect(page.getByTestId("vta-row-rotate-control-key")).toBeVisible();
    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
  });

  test("an ML-DSA-87 control key is not prompted", async ({ page }) => {
    await serve(
      page,
      { control_key_algorithm: "mldsa87", pqc_rotation_available: true },
      "mldsa87",
    );
    await open(page);

    await expect(page.getByTestId("vta-row-rotate-control-key")).toBeVisible();
    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
    await expect(page.getByTestId("vta-control-key-pqc-rotate")).toHaveCount(0);
  });

  test("nothing is prompted when the gateway does not report the algorithm", async ({
    page,
  }) => {
    await serve(page, {});
    await open(page);

    await expect(page.getByTestId("vta-row-rotate-control-key")).toBeVisible();
    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
    await expect(page.getByTestId("vta-control-key-pqc-rotate")).toHaveCount(0);
  });

  test("nothing is prompted without key_management.edit", async ({ page }) => {
    await withoutKeyManagement(page);
    await serve(page, offered, "ed25519");
    await open(page);

    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
    await expect(page.getByTestId("vta-control-key-pqc-rotate")).toHaveCount(0);
  });

  test("nothing is prompted on a row while its rotation is under way", async ({
    page,
  }) => {
    await serve(page, {
      control_key_algorithm: "ed25519",
      pqc_rotation_available: false,
      rotation: {
        phase: "introduced",
        previous_verification_method: "#key-1",
        next_verification_method: "#key-2",
        started_at: "2026-11-10T10:00:00Z",
        give_up_at: "2026-11-10T10:05:30Z",
        attempts: 1,
      },
    });
    await open(page);

    await expect(page.getByTestId("vta-row-rotation-status")).toBeVisible();
    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
  });
});
