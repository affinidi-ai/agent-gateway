/**
 * Workload Binding caller claims tests
 *
 * Covers the Transit Point Workload Binding caller field allowlist: a dot path into nested
 * claims is added and saved as written, and a path with an empty segment, whitespace around a
 * segment or more than 128 characters is refused under the field and blocks Save.
 *
 * The gateway API is mocked with `page.route`.
 */

import type {Page, Request} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-workload-binding-claims';
const LISTENER = 'https://gateway.example.com:9443';

type Json = Record<string, unknown>;

const surfaceFixture: Json = {
    surface_id: SURFACE_ID,
    name: 'Workload Binding fixture',
    description: 'Playwright fixture',
    status: 'active',
    tags: [],
    access_point: {
        listen_address: 'https://gateway.example.com',
        route: `/agents/${SURFACE_ID}`,
        protocol: 'a2a',
        caller_authentication: {
            methods: [{type: 'jwt_bearer', jwt_verification_strategy_id: 'callers', audiences: ['agents']}],
        },
        publish_to_did_document: false,
        terminate_trace_id: false,
    },
    identity_slots: {inbound: {type: 'from_jwt_claim', claim: 'sub'}},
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
                listen_path: '/agents/partner',
                target_endpoint: 'https://partner.example.com',
                require_transit_token: true,
                workload_binding: {enabled: true, caller_source: 'transit_token', caller_context_fields: ['sub']},
            },
        ],
    },
};

async function mockSurface(page: Page, saved: Request[]) {
    let current = surfaceFixture;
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
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async route => {
        const request = route.request();
        if (request.method() === 'PUT') {
            saved.push(request);
            current = {...request.postDataJSON(), surface_id: SURFACE_ID};
            await route.fulfill({json: current});
        } else if (request.method() === 'GET') {
            await route.fulfill({json: current});
        } else {
            await route.fallback();
        }
    });
}

async function openWorkloadBinding(page: Page) {
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await page.getByTestId('surface-node-workload-binding').click();
    await expect(page.getByTestId('workload-binding-field-sub')).toBeVisible();
}

async function addField(page: Page, entry: string) {
    await page.getByTestId('workload-binding-add-field-input').fill(entry);
    await page.getByTestId('workload-binding-add-field-button').click();
}

const saveButton = (page: Page) => page.locator('button.btn-primary:has(.fa-save)');

const savedFields = (request: Request): string[] =>
    (request.postDataJSON().transit as {points: Array<{workload_binding: {caller_context_fields: string[]}}>})
        .points[0].workload_binding.caller_context_fields;

test.describe('Workload Binding caller claims', () => {
    test('a dot path into nested claims is added and saved as written', async ({page}) => {
        const saved: Request[] = [];
        await mockSurface(page, saved);
        await openWorkloadBinding(page);

        await addField(page, 'realm_access.roles');
        await expect(page.getByTestId('workload-binding-field-realm_access.roles')).toBeVisible();
        await saveButton(page).click();

        await expect.poll(() => saved.length).toBe(1);
        expect(savedFields(saved[0])).toEqual(['sub', 'realm_access.roles']);
    });

    for (const [entry, reason] of [
        ['realm_access..roles', "Caller field 'realm_access..roles' has an empty path segment"],
        ['realm_access. roles', "Caller field 'realm_access. roles' has whitespace around a path segment"],
        [`claims.${'a'.repeat(122)}`, `Caller field 'claims.${'a'.repeat(121)}…' is longer than 128 characters`],
    ]) {
        test(`the caller field ${entry.slice(0, 24)} is refused under the field and blocks Save`, async ({page}) => {
            const saved: Request[] = [];
            await mockSurface(page, saved);
            await openWorkloadBinding(page);

            await addField(page, entry);
            await saveButton(page).click();

            await expect(page.locator('#app-toast')).toContainText(reason);
            await expect(page.getByTestId('workload-binding-add-field-input')).toHaveClass(/is-invalid/);
            await expect(page.locator('.config-section .text-danger')).toContainText(reason);
            expect(saved).toHaveLength(0);
        });
    }
});
