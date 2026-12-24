/**
 * The arrow between an Agent node and the element it is connected to
 *
 * The arrow points the way the node's Arrow Direction says: when the surface
 * loads, and as soon as the direction changes.
 */

import type {Page} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-canvas-arrow-direction';
const AGENT_NODE = 'ui-test-agent';
const ACCESS_POINT_NODE = 'access-point';

function surfaceFixture(direction: 'outbound' | 'inbound') {
    return {
        surface_id: SURFACE_ID,
        name: 'Canvas arrow direction fixture',
        description: 'Playwright fixture',
        status: 'active',
        tags: [],
        access_point: {
            listen_address: '0.0.0.0:0',
            route: '/ui-test-canvas-arrow-direction',
            protocol: 'mcp',
            public: true,
            publish_to_did_document: false,
            terminate_trace_id: false,
        },
        target: {
            endpoint: 'http://localhost:9999',
            mcp_tool_policies_enabled: false,
            identity_injection: {inject_vp: false},
            mpp_auto_pay: false,
        },
        canvas: {
            nodes: [
                {
                    id: AGENT_NODE,
                    type: 'npc-agent',
                    label: 'Agent',
                    parentId: ACCESS_POINT_NODE,
                    config: {connection_direction: direction},
                },
            ],
        },
    };
}

async function openSurface(page: Page, direction: 'outbound' | 'inbound') {
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async (route) => {
        if (route.request().method() === 'GET') {
            await route.fulfill({json: surfaceFixture(direction)});
        } else {
            await route.fallback();
        }
    });
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await expect(page.locator(`[data-node-id="${AGENT_NODE}"]`)).toBeVisible();
}

async function panCanvasRight(page: Page) {
    const box = await page.locator(`svg:has([data-node-id="${ACCESS_POINT_NODE}"])`).boundingBox();
    if (!box) throw new Error('canvas not found');
    const y = box.y + box.height - 20;
    await page.mouse.move(box.x + 40, y);
    await page.mouse.down();
    await page.mouse.move(box.x + 340, y, {steps: 10});
    await page.mouse.up();
}

function arrow(page: Page, from: string, to: string) {
    return page.locator(`line.link[data-source-id="${from}"][data-target-id="${to}"]`);
}

test.describe('Surface canvas — Agent node arrow', () => {
    test('an Agent node stored as inbound is drawn pointing at the Access Point', async ({page}) => {
        await openSurface(page, 'inbound');

        await expect(arrow(page, AGENT_NODE, ACCESS_POINT_NODE)).toHaveCount(1);
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(0);
    });

    test('changing the Arrow Direction flips the arrow at once', async ({page}) => {
        await openSurface(page, 'outbound');
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(1);

        await panCanvasRight(page);
        await page.locator(`[data-node-id="${AGENT_NODE}"]`).click();
        await page.locator('select:has(option[value="inbound"])').selectOption('inbound');

        await expect(arrow(page, AGENT_NODE, ACCESS_POINT_NODE)).toHaveCount(1);
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(0);
    });
});
