/**
 * Secrets created in place from a Surface Builder secret picker
 *
 * Covers Add secret on a Transit Point's target authentication secret: the dialog opens over the
 * editor, creates the secret and selects it while an unsaved edit stays and is saved with it, a
 * refused create keeps the dialog, the picker and the edit, and Cmd/Ctrl+S in the dialog creates
 * the secret without saving the surface.
 *
 * The gateway API is mocked with `page.route`.
 */

import type {Page, Request} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-secret-in-place';
const DIALOG = 'transit-point-target-auth-secret-add-button-dialog';
const LISTENER = 'https://gateway.example.com:9443';

type Json = Record<string, unknown>;

const PARTNER_SECRET = {id: 'secret-1', name: 'Partner key', secret_id: 'partner-key', secret_type: 'General'};

function surfaceFixture(): Json {
    return {
        surface_id: SURFACE_ID,
        name: 'Secret in place fixture',
        description: 'Playwright fixture',
        status: 'active',
        tags: [],
        access_point: {
            listen_address: '0.0.0.0:0',
            route: `/${SURFACE_ID}`,
            protocol: 'a2a',
            caller_authentication: {
                methods: [
                    {
                        type: 'api_key',
                        secret_id: 'caller-key',
                        extraction: {source: 'http_header', field: 'X-Api-Key'},
                    },
                ],
            },
            publish_to_did_document: false,
            terminate_trace_id: false,
        },
        target: {
            endpoint: 'https://agent.example.com',
            mcp_tool_policies_enabled: false,
            identity_injection: {inject_vp: false},
            mpp_auto_pay: false,
        },
        transit: {
            points: [
                {
                    id: 'tp-1',
                    alias: 'partner',
                    protocol: 'a2a',
                    listen_address: LISTENER,
                    target_endpoint: 'https://partner.example.com',
                    require_transit_token: true,
                    target_auth: {
                        method: {
                            static_secret: {
                                secret_id: 'partner-key',
                                header_name: 'X-Partner-Key',
                                header_format: '{value}',
                            },
                        },
                        auth_type: 'custom',
                        fallback: 'reject',
                    },
                },
            ],
        },
    };
}

interface Mocks {
    saved: Request[];
    creates: Request[];
}

/** Serves the surface, the secret list and the limits; `answerCreate` answers `POST /secrets/new`. */
async function mockGateway(page: Page, answerCreate: (body: Json) => {status: number; json: Json}): Promise<Mocks> {
    const mocks: Mocks = {saved: [], creates: []};
    const secrets: Json[] = [PARTNER_SECRET];
    let surface = surfaceFixture();
    await page.route(/\/api\/v1\/credential-providers\/?$/, route => route.fulfill({json: []}));
    await page.route(/\/api\/v1\/limits\/?$/, route => route.fulfill({json: []}));
    await page.route(/\/api\/v1\/config\/surface-routing(\?.*)?$/, route =>
        route.fulfill({
            json: {
                available_listen_addresses: ['https://gateway.example.com'],
                available_outbound_listen_addresses: [LISTENER],
                shared_hostname_outbound_addresses: [],
                channel_path_prefix: [{id: 'agents', name: 'agents', prefix: '/agents'}],
            },
        }),
    );
    await page.route('**/api/v1/secrets/', route => route.fulfill({json: secrets}));
    await page.route('**/api/v1/secrets/new', async route => {
        mocks.creates.push(route.request());
        const answer = answerCreate(route.request().postDataJSON());
        if (answer.status === 201) secrets.push(answer.json);
        await route.fulfill({status: answer.status, json: answer.json});
    });
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async route => {
        const request = route.request();
        if (request.method() === 'PUT') {
            mocks.saved.push(request);
            surface = {...request.postDataJSON(), surface_id: SURFACE_ID};
            await route.fulfill({json: surface});
        } else if (request.method() === 'GET') {
            await route.fulfill({json: surface});
        } else {
            await route.fallback();
        }
    });
    return mocks;
}

const created = (body: Json): {status: number; json: Json} => ({
    status: 201,
    json: {
        id: 'secret-new',
        name: body.name,
        secret_id: body.secret_id,
        secret_type: body.secret_type,
        tags: [],
        created_at: '2026-12-04T00:00:00Z',
        updated_at: '2026-12-04T00:00:00Z',
    },
});

const saveButton = (page: Page) => page.locator('button.btn-primary:has(.fa-save)');
const headerName = (page: Page) => page.getByPlaceholder('X-Auth');
const secretPicker = (page: Page) => page.getByTestId('transit-point-target-auth-secret');

/** Opens the Transit Point, renames its header without saving and opens Add secret. */
async function openDialogOverAnUnsavedEdit(page: Page) {
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await page.getByTestId('surface-node-transit-point-a2a').click();
    await expect(secretPicker(page)).toHaveValue('partner-key');
    await headerName(page).fill('X-Partner-Token');
    await page.getByTestId('transit-point-target-auth-secret-add-button').click();
    await expect(page.getByTestId(DIALOG)).toBeVisible();
    await page.getByTestId(`${DIALOG}-name`).fill('Billing token');
    await page.getByTestId(`${DIALOG}-value`).fill('s3cret-value');
    await expect(page.getByTestId(`${DIALOG}-id`)).toHaveValue('billing_token');
}

test.describe('Add secret in the Surface Builder', () => {
    test('creates and selects a secret while an unsaved edit stays and is saved with it', async ({page}) => {
        const mocks = await mockGateway(page, created);
        await openDialogOverAnUnsavedEdit(page);

        await page.getByTestId(`${DIALOG}-create-button`).click();

        await expect(page.getByTestId(DIALOG)).toHaveCount(0);
        await expect(secretPicker(page)).toHaveValue('billing_token');
        await expect(headerName(page)).toHaveValue('X-Partner-Token');
        expect(mocks.creates).toHaveLength(1);
        expect(mocks.creates[0].postDataJSON()).toMatchObject({
            name: 'Billing token',
            secret_id: 'billing_token',
            value: 's3cret-value',
        });
        expect(mocks.saved).toHaveLength(0);

        await saveButton(page).click();
        await expect.poll(() => mocks.saved.length).toBe(1);
        const points = (mocks.saved[0].postDataJSON().transit as {points: Array<{target_auth: Json}>}).points;
        expect(points[0].target_auth.method).toMatchObject({
            static_secret: {secret_id: 'billing_token', header_name: 'X-Partner-Token'},
        });
    });

    test('a refused create keeps the dialog with the reason, the picked secret and the unsaved edit', async ({page}) => {
        const mocks = await mockGateway(page, () => ({
            status: 400,
            json: {message: "A secret with secret_id 'billing_token' already exists"},
        }));
        await openDialogOverAnUnsavedEdit(page);

        await page.getByTestId(`${DIALOG}-create-button`).click();

        await expect(page.getByTestId(`${DIALOG}-error`)).toContainText(
            "A secret with secret_id 'billing_token' already exists",
        );
        await expect(page.getByTestId(DIALOG)).toBeVisible();
        await page.getByTestId(`${DIALOG}-cancel-button`).click();
        await expect(page.getByTestId(DIALOG)).toHaveCount(0);
        await expect(secretPicker(page)).toHaveValue('partner-key');
        await expect(headerName(page)).toHaveValue('X-Partner-Token');
        expect(mocks.saved).toHaveLength(0);
    });

    test('Cmd/Ctrl+S in the dialog creates the secret and does not save the surface', async ({page}) => {
        const mocks = await mockGateway(page, created);
        await openDialogOverAnUnsavedEdit(page);

        await page.getByTestId(`${DIALOG}-value`).press('ControlOrMeta+s');

        await expect(page.getByTestId(DIALOG)).toHaveCount(0);
        await expect(secretPicker(page)).toHaveValue('billing_token');
        expect(mocks.creates).toHaveLength(1);
        expect(mocks.saved).toHaveLength(0);
    });
});
