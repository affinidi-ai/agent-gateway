/**
 * A trust registry added by Admin DID: the Add Trust Registry wizard's details, Complete and
 * failure views, and the registry page's Check access result.
 *
 * Every `/trust-registries` call is served by `page.route` mocks, so the spec needs no trust
 * registry and no mediator. Every control is located by test id.
 */

import type { Page, Route } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";

const BASE_URL = process.env.AG_BASE_URL || "http://localhost:8080";

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });

const ADMIN_DID = "did:peer:2.Ez6LSgatewayadmindidforthisregistryplaywright";

const registry = (connection_status: string) => ({
  id: "tr-admin",
  name: "OSS registry",
  description: "",
  transport: "admin_did",
  oob_url: "",
  our_did: ADMIN_DID,
  registry_did: "did:web:registry.example",
  mediator_did: "did:web:mediator.example",
  connection_status,
  status: "active",
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
});

interface Calls {
  creates: unknown[];
  deletes: number;
  reconnects: number;
}

async function mockRegistries(
  page: Page,
  create: (route: Route) => Promise<void>,
): Promise<Calls> {
  const calls: Calls = { creates: [], deletes: 0, reconnects: 0 };
  let stored = registry("failed");
  await page.route("**/api/v1/trust-registries", (route) => {
    if (route.request().method() === "POST") {
      calls.creates.push(route.request().postDataJSON());
      return create(route);
    }
    return json(route, [stored]);
  });
  await page.route("**/api/v1/trust-registries/tr-admin", (route) => {
    if (route.request().method() === "DELETE") {
      calls.deletes += 1;
      return route.fulfill({ status: 204 });
    }
    return json(route, stored);
  });
  await page.route("**/api/v1/trust-registries/tr-admin/reconnect", (route) => {
    calls.reconnects += 1;
    stored = registry("awaiting_approval");
    return json(route, stored);
  });
  return calls;
}

const refusedCreate = (route: Route) =>
  json(
    route,
    {
      error: "Trust registry connection failed",
      trust_registry_id: "tr-admin",
    },
    502,
  );

async function submitAdminDidDetails(page: Page) {
  await page.goto(`${BASE_URL}/trust-registries/wizard`);
  await page.getByLabel("Name *").fill("OSS registry");
  await page
    .getByTestId("trust-registry-transport-select")
    .selectOption("admin_did");
  await page
    .getByTestId("trust-registry-registry-did-input")
    .fill("did:web:registry.example");
  await page
    .getByTestId("trust-registry-mediator-did-input")
    .fill("did:web:mediator.example");
  await page.getByTestId("wizard-next").click();
}

test.describe("Trust registry by admin DID", () => {
  test("the details step asks for the connection method before its fields and the DID method", async ({
    page,
  }) => {
    await mockRegistries(page, refusedCreate);
    await page.goto(`${BASE_URL}/trust-registries/wizard`);
    await page
      .getByTestId("trust-registry-transport-select")
      .selectOption("admin_did");

    const order = await page
      .getByTestId("wizard-step-details")
      .locator("label")
      .allTextContents();
    expect(order.map((label) => label.trim())).toEqual([
      "Name *",
      "Description",
      "Connection Method",
      "Registry DID *",
      "Mediator DID *",
      "DID Method",
    ]);
  });

  test("Complete waits for the registry's operator and shows the admin DID once", async ({
    page,
  }) => {
    const calls = await mockRegistries(page, (route) =>
      json(route, registry("awaiting_approval")),
    );
    await submitAdminDidDetails(page);

    await expect(
      page.getByTestId("trust-registry-complete-heading"),
    ).toHaveText("Registry added — waiting for its operator");
    await expect(page.getByTestId("trust-registry-admin-did")).toHaveText(
      ADMIN_DID,
    );
    await expect(page.getByText(ADMIN_DID, { exact: true })).toHaveCount(1);
    await expect(
      page.getByTestId("trust-registry-admin-dids-example"),
    ).toHaveText("ADMIN_DIDS=<existing DIDs>,<this DID>");
    await expect(
      page.getByTestId("trust-registry-admin-authorities-example"),
    ).toHaveText(
      'ADMIN_AUTHORITIES={"<this DID>":["did:web:authority.example"]}',
    );
    expect(calls.creates).toEqual([
      {
        name: "OSS registry",
        description: "",
        did_method: "web",
        transport: "admin_did",
        registry_did: "did:web:registry.example",
        mediator_did: "did:web:mediator.example",
      },
    ]);

    await page.getByTestId("trust-registry-complete-open-button").click();
    await expect(page).toHaveURL(/\/trust-registries\/tr-admin$/);
  });

  test("Retry after a refused create reconnects the same registry instead of creating another", async ({
    page,
  }) => {
    const calls = await mockRegistries(page, refusedCreate);
    await submitAdminDidDetails(page);

    await expect(page.getByTestId("wizard-step-connect-failed")).toBeVisible();
    await expect(
      page.getByTestId("trust-registry-connect-mediator-refused"),
    ).toBeVisible();
    await expect(page.getByTestId("trust-registry-admin-did")).toHaveText(
      ADMIN_DID,
    );

    await page.getByTestId("trust-registry-connect-retry-button").click();

    await expect(
      page.getByTestId("trust-registry-complete-heading"),
    ).toHaveText("Registry added — waiting for its operator");
    expect(calls.reconnects).toBe(1);
    expect(calls.creates).toHaveLength(1);
  });

  test("Back to details deletes the refused registry and keeps the details", async ({
    page,
  }) => {
    const calls = await mockRegistries(page, refusedCreate);
    await submitAdminDidDetails(page);

    await page.getByTestId("wizard-back").click();

    await expect(page.getByTestId("wizard-step-details")).toBeVisible();
    expect(calls.deletes).toBe(1);
    await expect(page.getByLabel("Name *")).toHaveValue("OSS registry");
    await expect(
      page.getByTestId("trust-registry-registry-did-input"),
    ).toHaveValue("did:web:registry.example");
  });

  test("the registry page shows the Check access result next to the button", async ({
    page,
  }) => {
    await mockRegistries(page, refusedCreate);
    await page.route("**/api/v1/trust-registries/tr-admin", (route) =>
      json(route, registry("awaiting_approval")),
    );
    const answers = [registry("awaiting_approval"), registry("connected")];
    await page.route(
      "**/api/v1/trust-registries/tr-admin/check-access",
      (route) => json(route, answers.shift()),
    );
    await page.goto(`${BASE_URL}/trust-registries/tr-admin`);

    const actions = page.getByTestId("trust-registry-editor-actions");
    const result = page.getByTestId("trust-registry-editor-action-result");
    await expect(
      page.getByTestId("trust-registry-admin-did-setup"),
    ).toBeVisible();
    await expect(page.getByText(ADMIN_DID, { exact: true })).toHaveCount(1);

    await page.getByTestId("trust-registry-editor-check-access-button").click();
    await expect(result).toHaveAttribute("role", "status");
    await expect(actions).toContainText(
      "The registry doesn't list this gateway's admin DID yet",
    );
    await expect(result.locator(".alert")).toHaveClass(/alert-warning/);
    await expect(
      page.getByTestId("page-trust-registry-editor").getByRole("alert"),
    ).toHaveCount(0);

    await page.getByTestId("trust-registry-editor-check-access-button").click();
    await expect(result.locator(".alert")).toHaveClass(/alert-success/);
    await expect(page.getByTestId("trust-registry-editor-status")).toHaveText(
      "CONNECTED",
    );
    await expect(
      page.getByTestId("trust-registry-admin-did-setup"),
    ).toHaveCount(0);
  });
});
