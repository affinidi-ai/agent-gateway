/**
 * Where an API key method reads its key, in the Caller Context editor
 *
 * A new API key method reads an HTTP header and offers no other location. A
 * method stored reading MCP `_meta`, where the gateway reads no credential,
 * shows the location choice so its owner can move it to a header, after which
 * the choice is gone.
 */

import type {Page} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-caller-auth-credential-location';

const SURFACE_FIXTURE = {
    surface_id: SURFACE_ID,
    name: 'Caller credential location fixture',
    description: 'Playwright fixture',
    status: 'active',
    tags: [],
    access_point: {
        listen_address: '0.0.0.0:0',
        route: '/ui-test-caller-auth-credential-location',
        protocol: 'mcp',
        caller_authentication: {
            methods: [{type: 'api_key', extraction: {source: 'mcp_meta'}, secret_id: 'ui-test-keys'}],
        },
        publish_to_did_document: false,
        terminate_trace_id: false,
    },
    target: {
        endpoint: 'http://localhost:9999',
        mcp_tool_policies_enabled: false,
        identity_injection: {inject_vp: false},
        mpp_auto_pay: false,
    },
};

async function openStoredMethod(page: Page) {
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async (route) => {
        if (route.request().method() === 'GET') {
            await route.fulfill({json: SURFACE_FIXTURE});
        } else {
            await route.fallback();
        }
    });
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await page.locator('[data-node-id="caller-auth"]').click();
    await page.getByTestId('caller-auth-panel-method-0-configure-button').click();
    await expect(page.getByTestId('caller-auth-editor-method-settings')).toBeVisible();
}

test.describe('Caller Context — API key location', () => {
    test('a method stored reading MCP _meta is moved to a header', async ({page}) => {
        await openStoredMethod(page);
        const settings = page.getByTestId('caller-auth-editor-method-settings');

        await expect(settings.getByRole('radio', {name: /Protocol-Specific/})).toBeChecked();
        await settings.getByRole('radio', {name: /HTTP Header/}).click();

        await expect(settings.getByRole('radio')).toHaveCount(0);
        await expect(settings.getByLabel('HTTP Header Name')).toHaveValue('X-API-Key');
    });

    test('a new API key method offers only an HTTP header', async ({page}) => {
        await openStoredMethod(page);

        await page.getByTestId('caller-auth-editor-add-method-button').click();
        await page.getByTestId('caller-auth-editor-add-method-api_key').click();
        const settings = page.getByTestId('caller-auth-editor-method-settings');

        await expect(settings).toContainText('Method 2 settings');
        await expect(settings.getByRole('radio')).toHaveCount(0);
        await expect(settings.getByText('Protocol-Specific')).toHaveCount(0);
        await expect(settings.getByLabel('HTTP Header Name')).toHaveValue('X-API-Key');
    });
});
