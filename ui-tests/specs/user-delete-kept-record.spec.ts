/**
 * User delete and kept record tests
 *
 * Asserts the Users list and the Edit User page say what deleting a user does: the confirm step
 * names OpenID Connect or SAML for a user whose record is kept and says nothing for a passkey
 * user, and the success message follows the outcome the delete answers. A deleted user's kept
 * record shows its provider account and the deleted notice, keyed on `deleted` alone, and saving
 * it as Approved asks the gateway to restore it; nothing else ever does.
 */

import type {Page, Request} from '@playwright/test';
import {expect, test} from '../helpers/fixtures';

const BASE_URL = process.env.AG_BASE_URL || 'http://localhost:8080';

type SignInMethod = 'passkey' | 'oidc' | 'saml';
type DeleteOutcome = 'removed' | 'disabled';

interface UserFixture {
    user_id: string;
    username: string;
    role: 'administrator' | 'poweruser' | 'user';
    status: 'new' | 'approved' | 'disabled';
    is_primary: boolean;
    created_at: string;
    updated_at: string;
    sign_in_method: SignInMethod;
    deleted: boolean;
    oidc?: {issuer: string; subject: string};
    saml_id?: string;
}

/** A user as `GET /api/v1/users` returns one; `overrides` set what a test cares about. */
function userFixture(overrides: Partial<UserFixture> & Pick<UserFixture, 'user_id' | 'username'>): UserFixture {
    return {
        role: 'user',
        status: 'approved',
        is_primary: false,
        created_at: '2026-11-01T09:00:00Z',
        updated_at: '2026-11-02T09:00:00Z',
        sign_in_method: 'passkey',
        deleted: false,
        ...overrides,
    };
}

const PASSKEY_USER = userFixture({user_id: 'ui-test-delete-passkey', username: 'pat.passkey'});
const OIDC_USER = userFixture({
    user_id: 'ui-test-delete-oidc',
    username: 'olivia.oidc',
    sign_in_method: 'oidc',
});
const SAML_USER = userFixture({
    user_id: 'ui-test-delete-saml',
    username: 'sam.saml',
    sign_in_method: 'saml',
});
const KEPT_OIDC_USER = userFixture({
    user_id: 'ui-test-delete-kept',
    username: 'ui-test-delete-kept',
    status: 'disabled',
    sign_in_method: 'oidc',
    deleted: true,
    oidc: {issuer: 'https://idp.example.test', subject: 'sub-kept'},
});
const DISABLED_OIDC_USER = userFixture({
    user_id: 'ui-test-delete-disabled',
    username: 'dora.disabled',
    status: 'disabled',
    sign_in_method: 'oidc',
});

const USERS = [PASSKEY_USER, OIDC_USER, SAML_USER, KEPT_OIDC_USER, DISABLED_OIDC_USER];

interface UpdateAnswer {
    status: number;
    body: unknown;
}

interface UserRoutes {
    deletes: Request[];
    updates: Request[];
}

/**
 * Serve `users` from the user API: the list, each user, a `DELETE` answering `outcome`, and a
 * `PUT` answering `update` (by default the user with the status the request set).
 */
async function mockUsers(
    page: Page,
    options: {users?: UserFixture[]; outcome?: DeleteOutcome; update?: UpdateAnswer} = {},
): Promise<UserRoutes> {
    const users = options.users ?? USERS;
    const routes: UserRoutes = {deletes: [], updates: []};
    await page.route(/\/api\/v1\/users(\?.*)?$/, async (route) => {
        if (route.request().method() !== 'GET') {
            await route.fallback();
            return;
        }
        await route.fulfill({json: users});
    });
    await page.route(/\/api\/v1\/users\/([^/?]+)(\?.*)?$/, async (route) => {
        const request = route.request();
        const userId = decodeURIComponent(new URL(request.url()).pathname.split('/').pop() ?? '');
        const user = users.find((candidate) => candidate.user_id === userId);
        if (!user) {
            await route.fulfill({status: 404, body: 'User not found'});
            return;
        }
        switch (request.method()) {
            case 'GET':
                await route.fulfill({json: user});
                return;
            case 'DELETE':
                routes.deletes.push(request);
                await route.fulfill({json: {outcome: options.outcome ?? 'removed'}});
                return;
            case 'PUT': {
                routes.updates.push(request);
                const update = options.update ?? {
                    status: 200,
                    body: {...user, ...request.postDataJSON(), deleted: false},
                };
                await route.fulfill({status: update.status, json: update.body});
                return;
            }
            default:
                await route.fallback();
        }
    });
    return routes;
}

async function openUsersList(page: Page): Promise<void> {
    await page.goto(`${BASE_URL}/settings?tab=users`);
    await expect(page.getByTestId(`users-row-${PASSKEY_USER.user_id}`)).toBeVisible();
}

async function openEditUser(page: Page, user: UserFixture): Promise<void> {
    await page.goto(`${BASE_URL}/users/${user.user_id}`);
    await expect(page.getByText(`Edit User: ${user.username}`)).toBeVisible();
}

test.describe('Users list delete', () => {
    test('the confirm step says an OpenID Connect or SAML record is kept, and says nothing for a passkey user', async ({
        page,
    }) => {
        await mockUsers(page);
        await openUsersList(page);

        for (const [user, method] of [
            [OIDC_USER, 'OpenID Connect'],
            [SAML_USER, 'SAML'],
        ] as const) {
            const row = page.getByTestId(`users-row-${user.user_id}`);
            await page.getByTestId(`users-delete-button-${user.user_id}`).click();
            await expect(row.getByTestId('delete-confirm-notice')).toHaveText(
                `${method} user: the record is kept disabled, not removed.`,
            );
            await page.keyboard.press('Escape');
            await expect(row.getByTestId('delete-confirm-notice')).toHaveText('');
        }

        const passkeyRow = page.getByTestId(`users-row-${PASSKEY_USER.user_id}`);
        await page.getByTestId(`users-delete-button-${PASSKEY_USER.user_id}`).click();
        await expect(page.getByTestId(`users-delete-button-${PASSKEY_USER.user_id}`)).toHaveAttribute(
            'title',
            'Click again to confirm deletion',
        );
        await expect(passkeyRow.getByTestId('delete-confirm-notice')).toHaveCount(0);
    });

    test('a delete that keeps the record says the user is disabled, naming the method', async ({page}) => {
        const routes = await mockUsers(page, {outcome: 'disabled'});
        await openUsersList(page);

        await page.getByTestId(`users-delete-button-${OIDC_USER.user_id}`).click();
        await page.getByTestId(`users-delete-button-${OIDC_USER.user_id}`).click();

        await expect(page.locator('.alert-success')).toHaveText(
            'User disabled. Their OpenID Connect account stays on a disabled record and is refused at sign-in until an administrator approves them again.',
        );
        expect(routes.deletes.map((request) => request.url())).toEqual([
            `${BASE_URL}/api/v1/users/${OIDC_USER.user_id}`,
        ]);
    });

    test('a delete that removes the record says the user was deleted', async ({page}) => {
        await mockUsers(page, {outcome: 'removed'});
        await openUsersList(page);

        await page.getByTestId(`users-delete-button-${PASSKEY_USER.user_id}`).click();
        await page.getByTestId(`users-delete-button-${PASSKEY_USER.user_id}`).click();

        await expect(page.locator('.alert-success')).toHaveText('User deleted successfully');
    });

    test('a kept record shows its provider account, and a user who is only disabled shows none', async ({page}) => {
        await mockUsers(page);
        await openUsersList(page);

        await expect(page.getByTestId(`users-kept-account-${KEPT_OIDC_USER.user_id}`)).toHaveText(
            'OpenID Connect account sub-kept at https://idp.example.test',
        );
        await expect(page.getByTestId(`users-kept-account-${DISABLED_OIDC_USER.user_id}`)).toHaveCount(0);

        await page.getByTestId(`users-row-${KEPT_OIDC_USER.user_id}`).click();
        await expect(page.getByTestId('users-modal-kept-account')).toContainText('Deleted:');
    });
});

test.describe('Edit User page', () => {
    test('a kept record shows the deleted notice and its provider account', async ({page}) => {
        await mockUsers(page);

        await openEditUser(page, KEPT_OIDC_USER);

        await expect(page.getByTestId('edit-user-deleted-notice')).toContainText('This user was deleted.');
        await expect(page.getByTestId('edit-user-kept-account')).toHaveText(
            'OpenID Connect account sub-kept at https://idp.example.test',
        );
    });

    test('a user who is only disabled shows no deleted wording', async ({page}) => {
        await mockUsers(page);

        await openEditUser(page, DISABLED_OIDC_USER);

        await expect(page.getByTestId('edit-user-deleted-notice')).toHaveCount(0);
        await expect(page.getByTestId('edit-user-kept-account')).toHaveCount(0);
    });

    test('saving a kept record as Approved asks the gateway to restore it', async ({page}) => {
        const routes = await mockUsers(page);
        await openEditUser(page, KEPT_OIDC_USER);

        await page.locator('#status-approved').check();
        await page.getByRole('button', {name: 'Save'}).click();

        await expect(page.locator('#app-toast')).toContainText('User updated!');
        expect(routes.updates).toHaveLength(1);
        expect(routes.updates[0].postDataJSON()).toMatchObject({status: 'approved', restore: true});
    });

    test('approving a user who is only disabled never asks to restore them', async ({page}) => {
        const routes = await mockUsers(page);
        await openEditUser(page, DISABLED_OIDC_USER);

        await page.locator('#status-approved').check();
        await page.getByRole('button', {name: 'Save'}).click();

        await expect(page.locator('#app-toast')).toContainText('User updated!');
        expect(routes.updates).toHaveLength(1);
        expect(routes.updates[0].postDataJSON()).toMatchObject({status: 'approved'});
        expect(routes.updates[0].postDataJSON()).not.toHaveProperty('restore');
    });

    test('an approval the gateway refuses because the user was deleted meanwhile shows its message', async ({
        page,
    }) => {
        const routes = await mockUsers(page, {
            update: {
                status: 409,
                body: {
                    error: 'user_deleted',
                    message: 'This user was deleted. Reload the page to restore them.',
                },
            },
        });
        await openEditUser(page, DISABLED_OIDC_USER);

        await page.locator('#status-approved').check();
        await page.getByRole('button', {name: 'Save'}).click();

        await expect(page.getByRole('alert').filter({hasText: 'Reload the page to restore them.'})).toBeVisible();
        await expect(page).toHaveURL(`${BASE_URL}/users/${DISABLED_OIDC_USER.user_id}`);
        expect(routes.updates[0].postDataJSON()).not.toHaveProperty('restore');
    });

    test('deleting a user whose record is kept names the method in the confirm step and the message', async ({
        page,
    }) => {
        await mockUsers(page, {outcome: 'disabled'});
        await openEditUser(page, SAML_USER);

        const deleteButton = page.getByRole('button', {name: 'Delete User'});
        await deleteButton.click();
        await expect(page.getByTestId('delete-confirm-notice')).toContainText('This user signs in with SAML.');
        await deleteButton.click();

        await expect(page.locator('#app-toast')).toContainText(
            'User disabled. Their SAML account stays on a disabled record',
        );
    });

    test('deleting a passkey user asks without a notice and says the user was deleted', async ({page}) => {
        await mockUsers(page, {outcome: 'removed'});
        await openEditUser(page, PASSKEY_USER);

        const deleteButton = page.getByRole('button', {name: 'Delete User'});
        await deleteButton.click();
        await expect(page.getByTestId('delete-confirm-notice')).toHaveCount(0);
        await deleteButton.click();

        await expect(page.locator('#app-toast')).toContainText('User deleted successfully');
    });
});
