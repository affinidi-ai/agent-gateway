import type { Page, Route } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";

const BASE_URL = process.env.AG_BASE_URL || "http://localhost:8080";

const json = (route: Route, body: unknown) =>
  route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify(body),
  });

const remoteGateway = (id: string, extra: Record<string, unknown>) => ({
  id,
  name: `Peer ${id}`,
  description: `${id} gateway`,
  did: `did:web:${id}.example`,
  gateway_type: "remote",
  creation_type: "user",
  status: "active",
  role: "peer",
  created_at: "2026-10-01T00:00:00Z",
  updated_at: "2026-10-01T00:00:00Z",
  peer_last_seen_at: "2026-10-01T00:00:00Z",
  ...extra,
});

const GATEWAYS = [
  remoteGateway("gw-issuer", { issuer_did: "did:web:gw-issuer.example" }),
  remoteGateway("gw-no-issuer", {}),
  remoteGateway("gw-old-record", {
    issuer_did: "did:web:gw-old-record.example",
    didcomm_key_agreement: "classical",
  }),
  remoteGateway("gw-old-peer", {
    issuer_did: "did:web:gw-old-peer.example",
    didcomm_key_agreement: "needs_webvh_domain",
  }),
];

const withoutGatewaysEdit = (page: Page) =>
  page.route("**/api/v1/permissions", async (route) => {
    const response = await route.fetch();
    const permissions = await response.json();
    await route.fulfill({
      response,
      json: { ...permissions, "gateways.edit": false },
    });
  });

const open = async (page: Page) => {
  await page.route("**/api/v1/gateways", (route) => json(route, GATEWAYS));
  await page.goto(`${BASE_URL}/connections?tab=gateways`);
  for (const gateway of GATEWAYS) {
    await expect(page.getByTestId(`gateways-row-${gateway.id}`)).toBeVisible();
  }
};

const expectNoPqc = async (page: Page) => {
  for (const gateway of GATEWAYS) {
    await expect(
      page.getByTestId(`gateways-row-${gateway.id}`),
    ).not.toContainText(/PQC/i);
  }
};

test.describe("Gateways list: no post-quantum prompts", () => {
  test("no row offers or warns about post-quantum DIDComm, whatever its record says", async ({
    page,
  }) => {
    await open(page);

    await expectNoPqc(page);
    await expect(
      page.getByTestId("gateway-issuer-missing-gw-no-issuer"),
    ).toHaveText("ISSUER NOT ESTABLISHED");
    await expect(
      page.getByTestId("gateway-issuer-missing-gw-issuer"),
    ).toHaveCount(0);
    await expect(
      page.getByTestId("gateway-peer-last-seen-gw-issuer"),
    ).toBeVisible();
  });

  test("a user without gateways.edit sees no post-quantum text either", async ({
    page,
  }) => {
    await withoutGatewaysEdit(page);
    await open(page);

    await expectNoPqc(page);
    await expect(
      page.getByTestId("gateway-issuer-missing-gw-no-issuer"),
    ).toBeVisible();
  });

  test("opening a row still opens that gateway", async ({ page }) => {
    await open(page);

    await page.getByTestId("gateways-row-gw-issuer").click();

    await expect(page).toHaveURL(/\/gateways\/gw-issuer/);
  });
});
