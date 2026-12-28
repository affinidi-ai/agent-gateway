/**
 * The arrow between an external node and the element it is connected to
 *
 * An Agent node's arrow points the way its Arrow Direction says: when the
 * surface loads, and as soon as the direction changes. The External Target on
 * the Managed Agent keeps its request and response arrows whatever direction is
 * stored, so elements can always be dropped on them.
 */

import type {Page} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-canvas-arrow-direction';
const AGENT_NODE = 'ui-test-agent';
const ACCESS_POINT_NODE = 'access-point';
const MANAGED_AGENT_NODE = 'target';
const EXTERNAL_TARGET_NODE = '__managed-agent-npc__';

type Direction = 'outbound' | 'inbound';

const agentNode = (direction: Direction) => ({
    id: AGENT_NODE,
    type: 'npc-agent',
    label: 'Agent',
    parentId: ACCESS_POINT_NODE,
    config: {connection_direction: direction},
});

const externalTargetNode = (direction: Direction) => ({
    id: EXTERNAL_TARGET_NODE,
    type: 'npc-endpoint',
    label: 'External Target',
    parentId: MANAGED_AGENT_NODE,
    config: {connection_direction: direction, connected_to: MANAGED_AGENT_NODE},
});

function surfaceFixture(nodes: object[]) {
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
        canvas: {nodes},
    };
}

async function openSurface(page: Page, nodes: object[]) {
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async (route) => {
        if (route.request().method() === 'GET') {
            await route.fulfill({json: surfaceFixture(nodes)});
        } else {
            await route.fallback();
        }
    });
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await expect(page.getByTestId('surface-node-access-point')).toBeVisible();
}

function arrow(page: Page, from: string, to: string) {
    return page.getByTestId(`surface-arrow-${from}-to-${to}`);
}

async function panCanvasRight(page: Page) {
    const box = await page.getByTestId('surface-canvas').boundingBox();
    if (!box) throw new Error('canvas not found');
    const y = box.y + box.height - 20;
    await page.mouse.move(box.x + 40, y);
    await page.mouse.down();
    await page.mouse.move(box.x + 340, y, {steps: 10});
    await page.mouse.up();
}

async function dropBetween(
    page: Page,
    {elementType, elementLabel}: {elementType: string; elementLabel: string},
    nodeTypeA: string,
    nodeTypeB: string
) {
    const canvas = await page.getByTestId('surface-canvas').boundingBox();
    const a = await page.getByTestId(`surface-node-${nodeTypeA}`).boundingBox();
    const b = await page.getByTestId(`surface-node-${nodeTypeB}`).boundingBox();
    if (!canvas || !a || !b) throw new Error('canvas or node not found');
    await page.getByTestId('palette-filter').fill(elementLabel);
    await page.getByTestId(`palette-item-${elementType}`).dragTo(page.getByTestId('surface-canvas'), {
        targetPosition: {
            x: (a.x + a.width / 2 + b.x + b.width / 2) / 2 - canvas.x,
            y: (a.y + a.height / 2 + b.y + b.height / 2) / 2 - canvas.y,
        },
    });
}

test.describe('Surface canvas — Agent node arrow', () => {
    test('an Agent node stored as inbound is drawn pointing at the Access Point', async ({page}) => {
        await openSurface(page, [agentNode('inbound')]);

        await expect(arrow(page, AGENT_NODE, ACCESS_POINT_NODE)).toHaveCount(1);
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(0);
    });

    test('changing the Arrow Direction flips the arrow at once', async ({page}) => {
        await openSurface(page, [agentNode('outbound')]);
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(1);

        await panCanvasRight(page);
        await page.getByTestId('surface-node-npc-agent').click();
        await page.getByTestId('npc-arrow-direction').selectOption('inbound');

        await expect(arrow(page, AGENT_NODE, ACCESS_POINT_NODE)).toHaveCount(1);
        await expect(arrow(page, ACCESS_POINT_NODE, AGENT_NODE)).toHaveCount(0);
    });
});

test.describe('Surface canvas — External Target arrows', () => {
    for (const element of [
        {elementType: 'credential-delegation', elementLabel: 'Credential Delegation'},
        {elementType: 'mcp-tool-gating', elementLabel: 'MCP Tool Gating'},
    ]) {
        test(`${element.elementLabel} can be dropped while the External Target is stored as inbound`, async ({page}) => {
            await openSurface(page, [externalTargetNode('inbound')]);
            await expect(arrow(page, MANAGED_AGENT_NODE, EXTERNAL_TARGET_NODE)).toHaveCount(1);
            await expect(arrow(page, EXTERNAL_TARGET_NODE, MANAGED_AGENT_NODE)).toHaveCount(1);

            await dropBetween(page, element, 'target', 'npc-endpoint');

            await expect(page.getByTestId(`surface-node-${element.elementType}`)).toBeVisible();
        });
    }
});
