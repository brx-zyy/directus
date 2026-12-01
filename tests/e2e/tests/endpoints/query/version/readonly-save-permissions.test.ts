import { randomUUID } from 'node:crypto';
import { SchemaBuilder } from '@directus/schema-builder';
import {
	compareContentVersion,
	createContentVersion,
	createDirectus,
	createItem,
	createPolicy,
	createUser,
	promoteContentVersion,
	readItem,
	rest,
	saveToContentVersion,
	staticToken,
	updateItem,
	updatePolicy,
} from '@directus/sdk';
import { port } from '@utils/constants.js';
import { useSnapshot } from '@utils/use-snapshot.js';
import { expect, test } from 'vitest';

type Schema = {
	articles: Articles[];
};

type Articles = {
	id: number;
	title: string;
};

const schema = new SchemaBuilder()
	.collection('articles', (c) => {
		c.field('id').id();
		c.field('title').string();
	})
	.options({ versioning: true });

const snapshot = schema.snapshot();

const adminApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken('admin'));
const { collections } = await useSnapshot<Schema>(adminApi, snapshot);

test('read-only user can alter a content version that an editor can promote', async () => {
	const suffix = randomUUID();
	const attackerToken = randomUUID();

	const article = await adminApi.request(createItem(collections.articles, { title: 'original title' }));

	const version = await adminApi.request(
		createContentVersion({
			collection: collections.articles,
			item: String(article.id),
			key: `readonly-test-${suffix}`,
			name: 'Read-only authorization test',
		}),
	);

	await adminApi.request(saveToContentVersion(version.id, { title: 'admin draft title' }));

	const attacker = await adminApi.request(
		createUser({
			first_name: 'Read-only',
			last_name: 'Version Attacker',
			email: `version-${suffix}@example.com`,
			password: 'password',
			token: attackerToken,
		}),
	);

	const policy = await adminApi.request(
		createPolicy({
			admin_access: false,
			app_access: false,
			name: `Read-only version policy ${suffix}`,
			users: [{ user: attacker.id }],
			permissions: [],
		}),
	);

	await adminApi.request(
		updatePolicy(policy.id, {
			permissions: [
				{
					action: 'read',
					collection: collections.articles,
					fields: ['*'],
				} as any,
				{
					action: 'read',
					collection: 'directus_versions',
					fields: ['*'],
				} as any,
			],
		}),
	);

	const attackerApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken(attackerToken));

	// Control: the same account cannot update the source article through the normal item endpoint.
	await expect(
		attackerApi.request(updateItem(collections.articles, article.id, { title: 'unauthorized main-item update' })),
	).rejects.toMatchObject({
		errors: [expect.objectContaining({ extensions: expect.objectContaining({ code: 'FORBIDDEN' }) })],
	});

	// Control: the same account cannot directly update the version record without update permission.
	const directVersionUpdate = await fetch(`http://localhost:${port}/items/directus_versions/${version.id}`, {
		method: 'PATCH',
		headers: {
			Authorization: `Bearer ${attackerToken}`,
			'Content-Type': 'application/json',
		},
		body: JSON.stringify({ name: 'unauthorized version rename' }),
	});

	expect(directVersionUpdate.status).toBe(403);

	// Suspected gap: saving a content version may not enforce update permissions.
	await attackerApi.request(saveToContentVersion(version.id, { title: 'attacker-controlled draft title' }));

	const versionedArticle = await adminApi.request(
		readItem(collections.articles, article.id, {
			version: `readonly-test-${suffix}`,
			fields: ['id', 'title'],
		}),
	);

	expect(versionedArticle).toMatchObject({
		id: article.id,
		title: 'attacker-controlled draft title',
	});

	// The attacker can poison the saved version, but cannot promote it directly.
	const attackerComparison = await attackerApi.request(compareContentVersion(version.id));

	await expect(
		attackerApi.request(promoteContentVersion(version.id, attackerComparison.mainHash)),
	).rejects.toMatchObject({
		errors: [expect.objectContaining({ extensions: expect.objectContaining({ code: 'FORBIDDEN' }) })],
	});

	// Control: the published item remains unchanged until an authorized editor promotes the version.
	const articleBeforePromotion = await adminApi.request(
		readItem(collections.articles, article.id, { fields: ['id', 'title'] }),
	);

	expect(articleBeforePromotion).toMatchObject({
		id: article.id,
		title: 'original title',
	});

	const editorToken = randomUUID();

	const editor = await adminApi.request(
		createUser({
			first_name: 'Authorized',
			last_name: 'Editor',
			email: `editor-${suffix}@example.com`,
			password: 'password',
			token: editorToken,
		}),
	);

	const editorPolicy = await adminApi.request(
		createPolicy({
			admin_access: false,
			app_access: false,
			name: `Authorized version editor policy ${suffix}`,
			users: [{ user: editor.id }],
			permissions: [],
		}),
	);

	await adminApi.request(
		updatePolicy(editorPolicy.id, {
			permissions: [
				{
					action: 'read',
					collection: collections.articles,
					fields: ['*'],
				} as any,
				{
					action: 'read',
					collection: 'directus_versions',
					fields: ['*'],
				} as any,
				{
					action: 'update',
					collection: collections.articles,
					fields: ['title'],
				} as any,
			],
		}),
	);

	const editorApi = createDirectus<Schema>(`http://localhost:${port}`)
		.with(rest())
		.with(staticToken(editorToken));

	const editorComparison = await editorApi.request(compareContentVersion(version.id));
	await editorApi.request(promoteContentVersion(version.id, editorComparison.mainHash));

	const publishedArticle = await adminApi.request(
		readItem(collections.articles, article.id, { fields: ['id', 'title'] }),
	);

	expect(publishedArticle).toMatchObject({
		id: article.id,
		title: 'attacker-controlled draft title',
	});
});
