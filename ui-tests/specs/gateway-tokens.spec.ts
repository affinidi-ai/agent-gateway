/**
 * Gateway Tokens (STS/WAG) element
 *
 * The palette offers Gateway Tokens on an MCP surface whatever the
 * workload_authorization_grants flag. A stored mcp_http.authorization opens as
 * the element, whose panel shows the gateway's MCP issuer and the STS clients
 * and workload issuers that may get a token; the element is drawn
 * unconfigured while the gateway has no MCP issuer or nothing can get a token. A save after removing it
 * sends a null authorization, keeping the rest of mcp_http.
 */

import type {Page, Request} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';
import {withFeatureFlag} from '../helpers/featureFlags';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-gateway-tokens';
const ROUTE = '/ui-test-gateway-tokens';
const RESOURCE = `https://gateway.example${ROUTE}`;
const MCP_ISSUER = 'https://gateway.example/api/oauth2/mcp';

function surfaceFixture() {
    return {
        surface_id: SURFACE_ID,
        name: 'Gateway Tokens fixture',
        description: 'Playwright fixture',
        status: 'active',
        tags: [],
        protocol: 'mcp',
        access_point: {
            listen_address: 'https://gateway.example',
            route: ROUTE,
            protocol: 'mcp',
            public: false,
            publish_to_did_document: false,
            terminate_trace_id: false,
        },
        target: {
            endpoint: 'https://upstream.example/mcp',
            mcp_tool_policies_enabled: false,
            identity_injection: {inject_vp: false},
        },
        mcp_http: {
            allowed_origins: ['https://app.example'],
            authorization: {resource: RESOURCE, scopes: ['tools']},
        },
    };
}

async function serveSurface(page: Page, mcpIssuer: string | null = MCP_ISSUER, allowed = true) {
    await page.route(/\/api\/v1\/config\/surface-routing(\?.*)?$/, async (route) => {
        const response = await route.fetch();
        await route.fulfill({response, json: {...(await response.json()), mcp_issuer: mcpIssuer}});
    });
    await page.route(/\/api\/v1\/sts\/clients(\?.*)?$/, async (route) => {
        await route.fulfill({
            json: [{id: 'c1', client_id: 'alpha', name: 'Alpha', allowed_audiences: allowed ? [RESOURCE] : [], allowed_scopes: ['tools']}],
        });
    });
    await page.route(/\/api\/v1\/sts\/workload-issuers(\?.*)?$/, async (route) => {
        await route.fulfill({
            json: [{id: 'w1', name: 'Claude Managed Agents', allowed_resources: allowed ? [RESOURCE] : [], allowed_scopes: ['tools']}],
        });
    });
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async (route) => {
        const method = route.request().method();
        if (method === 'GET') {
            await route.fulfill({json: surfaceFixture()});
        } else if (method === 'PUT') {
            await route.fulfill({json: route.request().postDataJSON()});
        } else {
            await route.fallback();
        }
    });
}

function isSurfaceSave(request: Request) {
    return request.method() === 'PUT' && request.url().includes(`/api/v1/surfaces/${SURFACE_ID}`);
}

test.describe('Surface Builder — Gateway Tokens (STS/WAG)', () => {
    test('the palette offers Gateway Tokens on an MCP surface with the WAG flag off', async ({page}) => {
        await withFeatureFlag(page, 'workload_authorization_grants', false);
        await serveSurface(page);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await page.getByPlaceholder('Filter elements…').fill('Gateway');
        await expect(page.getByTestId('palette-item-gateway-tokens')).toContainText('Gateway Tokens (STS/WAG)');
    });

    test('a stored protection opens with the issuer and who can get a token', async ({page}) => {
        await withFeatureFlag(page, 'workload_authorization_grants', true);
        await serveSurface(page);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await page.locator('[data-node-id="gateway-tokens"]').click();
        await expect(page.getByTestId('gateway-tokens-resource-input')).toHaveValue(RESOURCE);
        await expect(page.getByTestId('gateway-tokens-source-mcp-issuer')).toContainText(MCP_ISSUER);
        await expect(page.getByTestId('gateway-tokens-source-sts-clients')).toContainText('1 may get a token: Alpha');
        await expect(page.getByTestId('gateway-tokens-source-workload-issuers')).toContainText(
            '1 may get a token: Claude Managed Agents',
        );
    });

    test('with the WAG flag off the workload issuers row offers to turn it on', async ({page}) => {
        await withFeatureFlag(page, 'workload_authorization_grants', false);
        await serveSurface(page);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await page.locator('[data-node-id="gateway-tokens"]').click();
        await expect(page.getByTestId('gateway-tokens-source-workload-issuers')).toContainText(
            'Workload Authorization Grants are turned off',
        );
        await expect(page.getByTestId('gateway-tokens-source-workload-issuers-turn-on-link')).toHaveAttribute(
            'href',
            '/settings?tab=admin',
        );
    });

    test('the element is drawn unconfigured while the gateway has no MCP issuer', async ({page}) => {
        await serveSurface(page, null);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await expect(page.locator('[data-node-id="gateway-tokens"]')).toContainText('No MCP issuer on this gateway');
        await page.locator('[data-node-id="gateway-tokens"]').click();
        await expect(page.getByTestId('gateway-tokens-source-mcp-issuer')).toContainText(
            'add sts.mcp_issuer to gateway.json and restart',
        );
    });

    test('the element is drawn unconfigured while nothing can get a token for it', async ({page}) => {
        await withFeatureFlag(page, 'workload_authorization_grants', true);
        await serveSurface(page, MCP_ISSUER, false);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await expect(page.locator('[data-node-id="gateway-tokens"]')).toContainText('Nothing can get a token yet');
        await page.locator('[data-node-id="gateway-tokens"]').click();
        await expect(page.getByTestId('gateway-tokens-no-source-warning')).toBeVisible();
    });

    test('removing Gateway Tokens saves a null authorization and keeps the other mcp_http settings', async ({page}) => {
        await serveSurface(page);
        await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
        await page.locator('[data-node-id="gateway-tokens"]').click();
        await page.getByRole('button', {name: 'Remove Gateway Tokens (STS/WAG)'}).click();

        const saved = page.waitForRequest(isSurfaceSave);
        await page.getByTestId('surface-save-button').click();
        expect((await saved).postDataJSON().mcp_http).toEqual({
            allowed_origins: ['https://app.example'],
            authorization: null,
        });
    });
});
