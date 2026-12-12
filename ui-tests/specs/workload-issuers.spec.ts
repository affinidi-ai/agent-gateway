/**
 * Workload issuer tests
 *
 * The Credentials page's Workload Issuers tab registers the agent platforms
 * whose Workload Authorization Grants the MCP issuer accepts. The list, the
 * surfaces and the save are answered by `page.route`, so nothing is written to
 * the gateway.
 */

import type {Page, Request} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';
import {captureFullPage} from '../helpers/screenshots';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const RESOURCE = 'https://gateway.example/mcp/tickets';
const MANAGED_ISSUER = 'https://identity.anthropic.com/issuers/iss_abc';

const SURFACES = [
    {
        surface_id: 'tickets',
        name: 'Tickets',
        description: '',
        status: 'active',
        tags: [],
        mcp_http: {authorization: {resource: RESOURCE, scopes: ['read']}},
        access_point: {listen_address: '0.0.0.0:0', route: '/mcp/tickets', protocol: 'mcp'},
        target: {endpoint: 'http://localhost:9999'},
    },
];

async function answerWorkloadIssuers(page: Page, onSave: {status: number; body: object} | null) {
    await page.route(/\/api\/v1\/sts\/workload-issuers(\?.*)?$/, async (route) => {
        const request = route.request();
        if (request.method() === 'GET') {
            await route.fulfill({json: []});
        } else if (request.method() === 'POST' && onSave) {
            await route.fulfill({status: onSave.status, json: onSave.body});
        } else {
            await route.fallback();
        }
    });
    await page.route(/\/api\/v1\/surfaces(\?.*)?$/, async (route) => {
        if (route.request().method() === 'GET') {
            await route.fulfill({json: SURFACES});
        } else {
            await route.fallback();
        }
    });
    await page.route(/\/api\/v1\/jwt-verification-strategies\/validate-jwks-uri$/, async (route) => {
        await route.fulfill({json: {valid: true}});
    });
}

function isCreate(request: Request) {
    return request.method() === 'POST' && /\/api\/v1\/sts\/workload-issuers$/.test(new URL(request.url()).pathname);
}

async function openNewIssuer(page: Page) {
    await page.goto(`${BASE_URL}/credentials?tab=workload-issuers`);
    await expect(page.getByText('No workload issuers yet')).toBeVisible();
    await page.getByTestId('workload-issuers-add-button').click();
    await expect(page.getByTestId('page-workload-issuer-editor')).toBeVisible();
}

async function fillPlatform(page: Page, issuer: string) {
    await page.getByTestId('workload-issuer-editor-name-input').fill('Claude agents');
    await page.getByTestId('workload-issuer-editor-issuer-input').fill(issuer);
    await page.getByTestId('workload-issuer-editor-jwks-uri-input').fill(`${issuer}/jwks.json`);
    await page.getByTestId('workload-issuer-editor-resource-select').selectOption(RESOURCE);
    await expect(page.getByTestId('workload-issuer-editor-resources')).toContainText('Tickets');
    await page.getByTestId('workload-issuer-editor-scopes-input').fill('read');
}

test.describe('Workload issuers', () => {
    test('registers a platform for an MCP Access Point picked from the list', async ({page}) => {
        await answerWorkloadIssuers(page, {status: 201, body: {id: 'wi-1'}});
        await openNewIssuer(page);
        await fillPlatform(page, MANAGED_ISSUER);
        await captureFullPage(page, 'workload-issuer-new');

        const saved = page.waitForRequest(isCreate);
        await page.getByTestId('workload-issuer-editor-save-button').click();
        expect((await saved).postDataJSON()).toEqual({
            name: 'Claude agents',
            issuer: MANAGED_ISSUER,
            jwks_source: {type: 'remote', jwks_uri: `${MANAGED_ISSUER}/jwks.json`},
            required_claim: null,
            accept_untyped_grants: false,
            allowed_resources: [RESOURCE],
            allowed_scopes: ['read'],
            max_ttl_secs: null,
        });
        await expect(page).toHaveURL(/\/credentials\?tab=workload-issuers$/);
    });

    test("registers one organisation of a shared platform, accepting the platform's untyped grants", async ({page}) => {
        await answerWorkloadIssuers(page, {status: 201, body: {id: 'wi-2'}});
        await openNewIssuer(page);
        await fillPlatform(page, 'https://identity.anthropic.com/agents');
        await page.getByTestId('workload-issuer-editor-require-claim-switch').check();
        await page.getByTestId('workload-issuer-editor-claim-value-input').fill('org_1');
        await page.getByTestId('workload-issuer-editor-untyped-switch').check();

        const saved = page.waitForRequest(isCreate);
        await page.getByTestId('workload-issuer-editor-save-button').click();
        const body = (await saved).postDataJSON();
        expect(body.required_claim).toEqual({name: 'tenant', value: 'org_1'});
        expect(body.accept_untyped_grants).toBe(true);
    });

    test("shows the gateway's refusal of an issuer another registration already covers", async ({page}) => {
        await answerWorkloadIssuers(page, {
            status: 409,
            body: {error: 'another workload issuer already accepts grants from this issuer'},
        });
        await openNewIssuer(page);
        await fillPlatform(page, MANAGED_ISSUER);
        await page.getByTestId('workload-issuer-editor-save-button').click();

        await expect(page.getByTestId('workload-issuer-editor-error')).toContainText(
            'another workload issuer already accepts grants from this issuer (409)',
        );
        await expect(page.getByTestId('page-workload-issuer-editor')).toBeVisible();
    });
});
