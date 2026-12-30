import type { Page, Route } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";

const BASE_URL = process.env.AG_BASE_URL || "http://localhost:8080";

const CLASSICAL = "gw-classical";
const NEEDS_DOMAIN = "gw-needs-domain";
const ML_KEM_PATH = `/api/v1/gateways/${CLASSICAL}/didcomm/ml-kem`;

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });

const remoteGateway = (id: string, didcommKeyAgreement: string) => ({
  id,
  name: `Peer ${id}`,
  description: `${id} gateway`,
  did: `did:web:${id}.example`,
  issuer_did: `did:web:${id}.example`,
  gateway_type: "remote",
  creation_type: "user",
  status: "active",
  role: "peer",
  created_at: "2026-10-01T00:00:00Z",
  updated_at: "2026-10-01T00:00:00Z",
  peer_last_seen_at: null,
  didcomm_key_agreement: didcommKeyAgreement,
});

const serve = async (page: Page, gateways: Array<Record<string, unknown>>) => {
  await page.route("**/api/v1/gateways", (route) => json(route, gateways));
};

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
  await page.goto(`${BASE_URL}/connections?tab=gateways`);
  await expect(page.getByTestId(`gateways-row-${CLASSICAL}`)).toBeVisible();
};

test.describe("Gateways: make DIDComm with a remote gateway PQC safe", () => {
  test("a classical connection is prompted, and cancelling keeps the prompt", async ({
    page,
  }) => {
    await serve(page, [remoteGateway(CLASSICAL, "classical")]);
    await open(page);

    const prompt = page.getByTestId(`gateway-didcomm-pqc-${CLASSICAL}`);
    await expect(prompt).toHaveText("Make DIDComm PQC safe");
    await prompt.click();

    await expect(
      page.getByTestId(`gateway-didcomm-pqc-confirm-text-${CLASSICAL}`),
    ).toContainText("ML-KEM-1024 and ML-KEM-768");
    await expect(prompt).toHaveCount(0);
    await expect(page).toHaveURL(/tab=gateways/);

    await page.getByTestId(`gateway-didcomm-pqc-cancel-${CLASSICAL}`).click();
    await expect(prompt).toBeVisible();
  });

  test("confirming posts the ML-KEM update and drops the prompt once the gateway is post-quantum", async ({
    page,
  }) => {
    let upgraded = false;
    await page.route("**/api/v1/gateways", (route) =>
      json(route, [
        remoteGateway(CLASSICAL, upgraded ? "post_quantum" : "classical"),
      ]),
    );
    const posts: string[] = [];
    await page.route(
      (url) => url.pathname === ML_KEM_PATH,
      (route) => {
        posts.push(`${route.request().method()} ${new URL(route.request().url()).pathname}`);
        upgraded = true;
        return json(route, {
          gateway_id: CLASSICAL,
          connection_points: [
            { connection_point_id: "cp-1", outcome: "upgraded" },
          ],
          peer_cache_seconds: 86400,
        });
      },
    );
    await open(page);

    await page.getByTestId(`gateway-didcomm-pqc-${CLASSICAL}`).click();
    await page.getByTestId(`gateway-didcomm-pqc-confirm-${CLASSICAL}`).click();

    await expect.poll(() => posts).toEqual([`POST ${ML_KEM_PATH}`]);
    await expect(page.getByText(/DIDComm keys updated/)).toBeVisible();
    await expect(page.getByTestId(`gateways-row-${CLASSICAL}`)).toBeVisible();
    await expect(
      page.getByTestId(`gateway-didcomm-pqc-${CLASSICAL}`),
    ).toHaveCount(0);
    await expect(
      page.getByTestId(`gateway-didcomm-pqc-confirm-${CLASSICAL}`),
    ).toHaveCount(0);
  });

  test("a did:peer or did:key connection shows the needs_webvh_domain warning and no prompt", async ({
    page,
  }) => {
    await serve(page, [
      remoteGateway(CLASSICAL, "classical"),
      remoteGateway(NEEDS_DOMAIN, "needs_webvh_domain"),
    ]);
    await open(page);

    const warning = page.getByTestId(`gateway-didcomm-needs-webvh-${NEEDS_DOMAIN}`);
    await expect(warning).toContainText("not PQC safe");
    await expect(warning).toContainText("did:webvh domain");
    await expect(
      page.getByTestId(`gateway-didcomm-pqc-${NEEDS_DOMAIN}`),
    ).toHaveCount(0);
    await expect(
      page.getByTestId(`gateway-didcomm-pqc-${CLASSICAL}`),
    ).toBeVisible();
  });

  test("a post-quantum connection shows neither the prompt nor the warning", async ({
    page,
  }) => {
    await serve(page, [
      remoteGateway(CLASSICAL, "classical"),
      remoteGateway("gw-pq", "post_quantum"),
    ]);
    await open(page);

    await expect(page.getByTestId("gateways-row-gw-pq")).toBeVisible();
    await expect(page.getByTestId("gateway-didcomm-pqc-gw-pq")).toHaveCount(0);
    await expect(
      page.getByTestId("gateway-didcomm-needs-webvh-gw-pq"),
    ).toHaveCount(0);
  });

  test("the prompt is absent without gateways.edit, the warning is not", async ({
    page,
  }) => {
    await withoutGatewaysEdit(page);
    await serve(page, [
      remoteGateway(CLASSICAL, "classical"),
      remoteGateway(NEEDS_DOMAIN, "needs_webvh_domain"),
    ]);
    await open(page);

    await expect(
      page.getByTestId(`gateway-didcomm-pqc-${CLASSICAL}`),
    ).toHaveCount(0);
    await expect(
      page.getByTestId(`gateway-didcomm-needs-webvh-${NEEDS_DOMAIN}`),
    ).toBeVisible();
  });
});
