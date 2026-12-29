import type { Page } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";

const BASE_URL = process.env.AG_BASE_URL || "http://localhost:8080";

const OLDER_GATEWAY_OFFER = {
  control_key_algorithm: "ed25519",
  pqc_rotation_available: true,
};

const deployment = {
  enabled: true,
  tier: "self-hosted",
  custody_claim: false,
  auto_provision_contexts: true,
  reserved_origins: [],
  control_did_method: "did_webvh",
  control_key: {
    control_did: "did:webvh:QmScid:gw.example.com:vta-auth",
    rotation_days: 0,
    ...OLDER_GATEWAY_OFFER,
  },
};

const connection = (id: string, controlDid: string | null) => ({
  id,
  name: `Custom VTA ${id}`,
  enabled: true,
  transport: "https",
  endpoint: "http://127.0.0.1:8100",
  vta_did: "did:key:z6MkVta",
  default_context_id: "gateway",
  control_did: controlDid,
  control_key_state: OLDER_GATEWAY_OFFER,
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

const CONNECTIONS = [
  connection("custom-1", "did:webvh:QmScid:gw.example.com:vta-auth:custom-1"),
  connection("custom-2", null),
];

/** Serves the tab and records the body of every rotation request. */
const serve = async (page: Page) => {
  const rotations: Array<string | null> = [];
  await page.route(/\/api\/v1\/vta\/connections(\?.*)?$/, (route) =>
    route.fulfill({ json: CONNECTIONS }),
  );
  await page.route(/\/api\/v1\/vta\/status(\?.*)?$/, (route) =>
    route.fulfill({ json: deployment }),
  );
  await page.route(/\/control-key\/rotate$/, (route) => {
    rotations.push(route.request().postData());
    return route.fulfill({
      json: {
        connection_id: "custom-1",
        control_did: CONNECTIONS[0].control_did,
        previous_control_did: deployment.control_key.control_did,
      },
    });
  });
  return rotations;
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

const expectNoPqc = async (page: Page) => {
  await expect(page.getByTestId("vta-control-key")).not.toContainText(/PQC/i);
  const table = page.locator("table", { hasText: CONNECTIONS[0].name });
  for (const { name } of CONNECTIONS) {
    await expect(table).toContainText(name);
  }
  await expect(table).not.toContainText(/PQC/i);
};

test.describe("Verifiable Trust Agent tab: no post-quantum prompts", () => {
  test("neither the control key card nor a connection offers a post-quantum rotation", async ({
    page,
  }) => {
    await serve(page);
    await open(page);

    await expectNoPqc(page);
    await expect(page.getByTestId("vta-row-pqc-rotate")).toHaveCount(0);
    await expect(page.getByTestId("vta-control-key-pqc-rotate")).toHaveCount(0);
  });

  test("a user without key management sees no post-quantum text either", async ({
    page,
  }) => {
    await withoutKeyManagement(page);
    await serve(page);
    await open(page);

    await expectNoPqc(page);
  });

  test("rotating the gateway's control key sends no algorithm", async ({
    page,
  }) => {
    const rotations = await serve(page);
    await open(page);

    await page.getByTestId("vta-control-key-rotate").click();
    await expect(
      page.getByTestId("vta-control-key-confirm-text"),
    ).not.toContainText(/ML-DSA|PQC/i);
    await page.getByTestId("vta-control-key-confirm").click();

    await expect.poll(() => rotations).toEqual([null]);
  });

  test("rotating a connection's control key sends no algorithm", async ({
    page,
  }) => {
    const rotations = await serve(page);
    await open(page);

    await page.getByTestId("vta-row-rotate-control-key").click();
    await expect(
      page.getByTestId("vta-row-rotate-confirm-text"),
    ).not.toContainText(/ML-DSA|PQC/i);
    await page.getByTestId("vta-row-rotate-confirm").click();

    await expect.poll(() => rotations).toEqual([null]);
  });
});
