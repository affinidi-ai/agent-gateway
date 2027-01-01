/**
 * Surface draft tests
 *
 * The surface editor keeps unsaved changes as a draft in this browser's localStorage, per
 * signed-in user, until Save and apply or Discard changes. Each test makes one change, the
 * Access Point's Public access switch, and checks what the person sees: the editor header's
 * count and "Kept in this browser only", the change mark, the return banner after a reload,
 * Back, Discard, Save and apply, a refused save, a surface saved or deleted by someone else
 * meanwhile, a new surface continued after a reload, the Surfaces list's Status column and
 * never-saved rows, the Sign Out warning, a second tab that deletes the draft, and what changes
 * while the browser refuses the draft.
 *
 * The saved surface, the Surfaces list and the sign-out request are mocked with `page.route`, so
 * nothing is written to the gateway. Drafts are read from the page's localStorage.
 */

import type {Page} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';
const SURFACE_ID = 'ui-test-surface-drafts';
const DRAFT_KEY_PREFIX = 'surface-builder-draft:v1:';
const A2A_STARTER_TEMPLATE = '75c89fd7-d83f-4213-be48-a3777dacf2dc';

type Json = Record<string, unknown>;

function savedSurface(description = 'Playwright fixture'): Json {
    return {
        surface_id: SURFACE_ID,
        name: 'Drafts fixture',
        description,
        status: 'active',
        tags: [],
        access_point: {
            listen_address: '0.0.0.0:0',
            route: `/${SURFACE_ID}`,
            protocol: 'a2a',
            public: true,
            publish_to_did_document: false,
            terminate_trace_id: false,
        },
        target: {
            endpoint: 'https://agent.example.com',
            mcp_tool_policies_enabled: false,
            identity_injection: {inject_vp: false},
            mpp_auto_pay: false,
        },
    };
}

interface SurfaceApi {
    /** The bodies of the saves sent, in order. */
    saves: Json[];
    /** What the gateway holds from now on: a surface someone else saved, or `null` once deleted. */
    store: (surface: Json | null) => void;
}

/** Serves the surface and the Surfaces list from one stored record, and records each save. */
async function mockSurfaceApi(page: Page, options: {refuseSave?: string} = {}): Promise<SurfaceApi> {
    const saves: Json[] = [];
    let stored: Json | null = savedSurface();
    await page.route(/\/api\/v1\/surfaces\/?(\?.*)?$/, async route => {
        if (route.request().method() !== 'GET') {
            await route.fallback();
            return;
        }
        await route.fulfill({json: stored ? [stored] : []});
    });
    await page.route(new RegExp(`/api/v1/surfaces/${SURFACE_ID}(\\?.*)?$`), async route => {
        const request = route.request();
        if (request.method() === 'GET') {
            if (stored) {
                await route.fulfill({json: stored});
            } else {
                await route.fulfill({
                    status: 404,
                    json: {error: 'Not Found', details: `Surface ${SURFACE_ID} not found`},
                });
            }
            return;
        }
        if (request.method() === 'PUT') {
            const body = request.postDataJSON() as Json;
            saves.push(body);
            if (options.refuseSave) {
                await route.fulfill({status: 400, json: {error: 'Bad Request', details: options.refuseSave}});
                return;
            }
            stored = {...body, surface_id: SURFACE_ID};
            await route.fulfill({json: stored});
            return;
        }
        await route.fallback();
    });
    return {
        saves,
        store: surface => {
            stored = surface;
        },
    };
}

/** The localStorage keys of the drafts this browser keeps. */
function draftKeys(page: Page): Promise<string[]> {
    return page.evaluate(
        prefix => Object.keys(window.localStorage).filter(key => key.startsWith(prefix)),
        DRAFT_KEY_PREFIX,
    );
}

/** Makes every draft write fail, as a browser that refuses storage does. */
async function refuseDraftStorage(page: Page): Promise<void> {
    await page.addInitScript(prefix => {
        const setItem = Storage.prototype.setItem;
        Storage.prototype.setItem = function (key: string, value: string) {
            if (key.startsWith(prefix)) throw new DOMException('Storage refused', 'QuotaExceededError');
            setItem.call(this, key, value);
        };
    }, DRAFT_KEY_PREFIX);
}

async function openSurface(page: Page): Promise<void> {
    await page.goto(`${BASE_URL}/surfaces/${SURFACE_ID}`);
    await expect(page.getByTestId('surface-node-access-point')).toBeVisible();
}

/** Turns Public access off on the saved surface's Access Point: one change. */
async function closeAccessPoint(page: Page): Promise<void> {
    await page.getByTestId('surface-node-access-point').click();
    const publicAccess = page.getByTestId('access-point-public-switch');
    await expect(publicAccess).toBeChecked();
    await publicAccess.uncheck();
}

/** Opens the saved surface and makes one change that the browser keeps. */
async function editAndKeep(page: Page): Promise<void> {
    await openSurface(page);
    await closeAccessPoint(page);
    await expect(page.getByTestId('surface-editor-kept')).toBeVisible();
}

async function expectPublicAccess(page: Page, on: boolean): Promise<void> {
    await page.getByTestId('surface-node-access-point').click();
    const publicAccess = page.getByTestId('access-point-public-switch');
    if (on) await expect(publicAccess).toBeChecked();
    else await expect(publicAccess).not.toBeChecked();
}

/**
 * Starts a new A2A surface from the starter template, which starts its draft, then turns Public
 * access on; returns the draft id. The switch is clicked only once the draft has started, as
 * starting it renders the editor again.
 */
async function startNewSurfaceDraft(page: Page): Promise<string> {
    await page.goto(`${BASE_URL}/surfaces/new`);
    await page.getByTestId(`surface-template-use-button-${A2A_STARTER_TEMPLATE}`).click();
    await expect(page).toHaveURL(/\/surfaces\/new\?draft=[0-9a-f-]{36}$/);
    await page.getByTestId('surface-node-access-point').click();
    const publicAccess = page.getByTestId('access-point-public-switch');
    await expect(publicAccess).not.toBeChecked();
    await publicAccess.check();
    return new URL(page.url()).searchParams.get('draft') as string;
}

/** Answers the sign-out request without ending the shared test session; returns its count. */
async function answerSignOut(page: Page): Promise<() => number> {
    let requests = 0;
    await page.route('**/api/auth/logout', route => {
        requests += 1;
        return route.fulfill({json: {}});
    });
    return () => requests;
}

async function openSignOutWarning(page: Page): Promise<void> {
    await page.getByTestId('topbar-user-menu-button').click();
    await page.getByTestId('topbar-sign-out-button').click();
    await expect(page.getByTestId('sign-out-drafts-confirm')).toBeVisible();
}

test.describe('Surface drafts: a saved surface', () => {
    test('a change is counted, marked and kept in this browser, and nothing is saved', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await openSurface(page);

        await closeAccessPoint(page);

        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        await expect(page.getByTestId('surface-editor-kept')).toHaveText('Kept in this browser only');
        await expect(page.getByTestId('surface-editor-lost')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-state')).toHaveText('Ready');
        await expect(
            page.getByTestId('surface-node-access-point').getByTestId('surface-node-change-mark'),
        ).toHaveCount(1);
        await expect(page.getByTestId('surface-node-change-mark')).toHaveCount(1);
        await expect.poll(() => draftKeys(page)).toHaveLength(1);
        expect(api.saves).toEqual([]);
    });

    test('a reload brings the change back under the return banner', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);

        await page.reload();

        const banner = page.getByTestId('surface-draft-banner');
        await expect(banner).toContainText('You have unsaved changes from');
        await expect(banner).toContainText(
            "They aren't live yet; the gateway is still running the last saved version.",
        );
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        await expect(page.getByTestId('surface-save-button')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-discard-button')).toHaveCount(0);
        await expectPublicAccess(page, false);
        expect(api.saves).toEqual([]);
    });

    test('Back leaves without asking, and the Surfaces list shows the unsaved change', async ({page}) => {
        await mockSurfaceApi(page);
        await editAndKeep(page);

        await page.getByTestId('surface-back-button').click();

        await expect(page).toHaveURL(/\/surfaces$/);
        await expect(page.getByTestId(`surfaces-state-${SURFACE_ID}`)).toHaveText('Ready');
        await expect(page.getByTestId(`surfaces-note-${SURFACE_ID}`)).toHaveText('· 1 unsaved change');

        await page.getByTestId(`surfaces-row-${SURFACE_ID}`).click();

        await expect(page.getByTestId('surface-draft-banner')).toBeVisible();
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
    });

    test('Discard asks first, then deletes the draft and shows the saved surface', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);
        await page.reload();

        await page.getByTestId('surface-draft-discard-button').click();
        const question = page.getByTestId('surface-draft-discard-confirm');
        await expect(question).toContainText('Discard changes?');
        await expect(question).toContainText(
            'Your unsaved changes are deleted. The surface stays as it was last saved.',
        );
        await expect(page.getByTestId('surface-draft-discard-confirm-cancel')).toBeFocused();
        await page.getByTestId('surface-draft-discard-confirm-cancel').click();

        await expect(question).toBeHidden();
        await expect(page.getByTestId('surface-draft-banner')).toBeVisible();
        expect(await draftKeys(page)).toHaveLength(1);

        await page.getByTestId('surface-draft-discard-button').click();
        await page.getByTestId('surface-draft-discard-confirm-confirm').click();

        await expect(page.getByTestId('surface-draft-banner')).toBeHidden();
        await expect(page.getByTestId('surface-editor-change-count')).toHaveCount(0);
        await expect.poll(() => draftKeys(page)).toEqual([]);
        await expectPublicAccess(page, true);
        expect(api.saves).toEqual([]);
    });

    test('Save and apply sends the change once and deletes the draft', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);

        await page.getByTestId('surface-save-button').click();

        await expect.poll(() => api.saves.length).toBe(1);
        expect((api.saves[0].access_point as Json).public).toBe(false);
        await expect(page.getByTestId('surface-editor-change-count')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-kept')).toHaveCount(0);
        await expect.poll(() => draftKeys(page)).toEqual([]);
    });

    test('a refused save keeps the draft and shows why', async ({page}) => {
        const reason = 'Listen path /ui-test-surface-drafts is already in use';
        const api = await mockSurfaceApi(page, {refuseSave: reason});
        await editAndKeep(page);

        await page.getByTestId('surface-save-button').click();

        await expect(page.getByTestId('surface-error-alert')).toContainText(reason);
        expect(api.saves).toHaveLength(1);
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        expect(await draftKeys(page)).toHaveLength(1);
    });

    test('Save sends nothing when someone else saved meanwhile, and Save anyway saves over it', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);
        api.store(savedSurface('Saved by someone else'));

        await page.getByTestId('surface-save-button').click();

        const banner = page.getByTestId('surface-changed-since-banner');
        await expect(banner).toContainText('This surface changed since you started editing.');
        await expect(banner).toContainText('"Save anyway" replaces whatever someone else saved in the meantime.');
        expect(api.saves).toEqual([]);

        await page.getByTestId('surface-changed-since-save-button').click();

        await expect.poll(() => api.saves.length).toBe(1);
        expect(api.saves[0].description).toBe('Playwright fixture');
        expect((api.saves[0].access_point as Json).public).toBe(false);
        await expect(banner).toBeHidden();
        await expect.poll(() => draftKeys(page)).toEqual([]);
    });

    test('reopening a draft of a surface saved by someone else shows that, not the return banner', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);
        api.store(savedSurface('Saved by someone else'));

        await page.reload();

        await expect(page.getByTestId('surface-changed-since-banner')).toBeVisible();
        await expect(page.getByTestId('surface-draft-banner')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('2 unsaved changes');
        await expectPublicAccess(page, false);
    });

    test('a surface deleted meanwhile offers Discard my changes, which deletes the draft', async ({page}) => {
        const api = await mockSurfaceApi(page);
        await editAndKeep(page);
        api.store(null);

        await page.reload();
        await page.getByTestId('surface-deleted-discard-button').click();
        await page.getByTestId('surface-draft-discard-confirm-confirm').click();

        await expect(page).toHaveURL(/\/surfaces$/);
        await expect.poll(() => draftKeys(page)).toEqual([]);
        expect(api.saves).toEqual([]);
    });
});

test.describe('Surface drafts: a new surface', () => {
    test('the first change starts a draft that a reload continues', async ({page}) => {
        const id = await startNewSurfaceDraft(page);

        await expect(page.getByTestId('surface-editor-kept')).toHaveText('Kept in this browser only');
        await expect(page.getByTestId('surface-editor-change-count')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-state')).toHaveText('Draft');

        await page.reload();

        await expect(page).toHaveURL(`${BASE_URL}/surfaces/new?draft=${id}`);
        await expect(page.getByTestId(`surface-template-use-button-${A2A_STARTER_TEMPLATE}`)).toHaveCount(0);
        await expectPublicAccess(page, true);
    });

    test('the Surfaces list shows it first, as Draft with no note, and opens it on Enter', async ({page}) => {
        await mockSurfaceApi(page);
        const id = await startNewSurfaceDraft(page);

        await page.getByTestId('add-surface-back-button').click();

        await expect(page).toHaveURL(/\/surfaces$/);
        await expect(page.getByTestId(/^surfaces-(draft-)?row-/).first()).toHaveAttribute(
            'data-testid',
            `surfaces-draft-row-${id}`,
        );
        await expect(page.getByTestId(`surfaces-state-${id}`)).toHaveText('Draft');
        await expect(page.getByTestId(`surfaces-note-${id}`)).toHaveCount(0);

        await page.getByTestId(`surfaces-draft-row-${id}`).focus();
        await page.keyboard.press('Enter');

        await expect(page).toHaveURL(`${BASE_URL}/surfaces/new?draft=${id}`);
    });

    test('Discard changes asks first, then deletes the draft and returns to the list', async ({page}) => {
        await startNewSurfaceDraft(page);

        await page.getByTestId('surface-editor-discard-button').click();
        await expect(page.getByTestId('add-surface-discard-confirm')).toContainText('Discard this unsaved surface?');
        await page.getByTestId('add-surface-discard-confirm-confirm').click();

        await expect(page).toHaveURL(/\/surfaces$/);
        await expect.poll(() => draftKeys(page)).toEqual([]);
    });
});

test.describe('Surface drafts: Sign Out', () => {
    test('warns how many drafts it deletes; Cancel keeps them and returns the focus to the user menu', async ({
        page,
    }) => {
        await mockSurfaceApi(page);
        const signOutRequests = await answerSignOut(page);
        await editAndKeep(page);

        await openSignOutWarning(page);

        await expect(page.getByTestId('sign-out-drafts-confirm')).toContainText('1 unsaved draft will be deleted');
        await expect(page.getByTestId('sign-out-drafts-confirm-confirm')).toHaveText('Sign Out');

        await page.getByTestId('sign-out-drafts-confirm-cancel').click();

        await expect(page.getByTestId('sign-out-drafts-confirm')).toBeHidden();
        await expect(page.getByTestId('topbar-user-menu-button')).toBeFocused();
        expect(signOutRequests()).toBe(0);
        expect(await draftKeys(page)).toHaveLength(1);
    });

    test('confirming deletes the drafts, then signs out', async ({page}) => {
        await mockSurfaceApi(page);
        const signOutRequests = await answerSignOut(page);
        await editAndKeep(page);

        await openSignOutWarning(page);
        await page.getByTestId('sign-out-drafts-confirm-confirm').click();

        await expect(page.getByTestId('page-login')).toBeVisible();
        expect(signOutRequests()).toBe(1);
        expect(await draftKeys(page)).toEqual([]);
    });
});

test.describe('Surface drafts: closing the tab', () => {
    test('closes without asking while the draft is kept', async ({page}) => {
        await mockSurfaceApi(page);
        await editAndKeep(page);
        const dialogs: string[] = [];
        page.on('dialog', dialog => {
            dialogs.push(dialog.type());
            void dialog.dismiss();
        });

        await page.close({runBeforeUnload: true});

        await expect.poll(() => page.isClosed()).toBe(true);
        expect(dialogs).toEqual([]);
    });

    test('asks first while the browser refuses the draft', async ({page}) => {
        await refuseDraftStorage(page);
        await mockSurfaceApi(page);
        await openSurface(page);
        await closeAccessPoint(page);
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        const dialog = page.waitForEvent('dialog');

        await page.close({runBeforeUnload: true});

        expect((await dialog).type()).toBe('beforeunload');
        await (await dialog).accept();
    });
});

test.describe('Surface drafts: two tabs on one surface', () => {
    test('a tab whose draft another tab deleted says its changes are lost if it leaves, and asks before it closes', async ({
        page,
    }) => {
        await mockSurfaceApi(page);
        await editAndKeep(page);
        const other = await page.context().newPage();
        await mockSurfaceApi(other);
        await openSurface(other);
        await expect(other.getByTestId('surface-draft-banner')).toBeVisible();

        await expectPublicAccess(other, false);
        await other.getByTestId('access-point-public-switch').check();

        await expect.poll(() => draftKeys(page)).toEqual([]);
        await expect(page.getByTestId('surface-editor-kept')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-lost')).toHaveText('Lost if you leave');
        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        const dialog = page.waitForEvent('dialog');
        await page.close({runBeforeUnload: true});
        expect((await dialog).type()).toBe('beforeunload');
        await (await dialog).accept();
        await other.close();
    });
});

test.describe('Surface drafts: while the browser refuses the draft', () => {
    test('the header says the changes are lost if you leave, and Back asks before leaving', async ({page}) => {
        await refuseDraftStorage(page);
        await mockSurfaceApi(page);
        await openSurface(page);
        await closeAccessPoint(page);

        await expect(page.getByTestId('surface-editor-change-count')).toHaveText('1 unsaved change');
        await expect(page.getByTestId('surface-editor-kept')).toHaveCount(0);
        await expect(page.getByTestId('surface-editor-lost')).toHaveText('Lost if you leave');

        await page.getByTestId('surface-back-button').click();

        await expect(page.getByTestId('surface-draft-discard-confirm')).toBeVisible();
        await expect(page).toHaveURL(new RegExp(`/surfaces/${SURFACE_ID}$`));

        await page.getByTestId('surface-draft-discard-confirm-confirm').click();

        await expect(page).toHaveURL(/\/surfaces$/);
        expect(await draftKeys(page)).toEqual([]);
    });
});
