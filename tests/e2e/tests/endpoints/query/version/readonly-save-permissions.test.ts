shell: /usr/bin/bash -e {0}
env:
  PNPM_HOME: /home/runner/setup-pnpm/node_modules/.bin
##[endgroup]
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
	internal_note: string;
};

const schema = new SchemaBuilder()
	.collection('articles', (c) => {
		c.field('id').id();
		c.field('title').string();
		c.field('internal_note').string();
	})
	.options({ versioning: true });

const snapshot = schema.snapshot();

const adminApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken('admin'));
const { collections } = await useSnapshot<Schema>(adminApi, snapshot);

test('read-only user can alter another user’s version and an editor can publish the modified delta', async () => {
	const suffix = randomUUID();
	const attackerToken = randomUUID();

	const article = await adminApi.request(createItem(collections.articles, { title: 'original title' }));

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
			name: `Version editor policy ${suffix}`,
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
					action: 'update',
					collection: collections.articles,
					fields: ['*'],
				} as any,
				{
					action: 'create',
					collection: 'directus_versions',
					fields: ['*'],
				} as any,
				{
					action: 'read',
					collection: 'directus_versions',
					fields: ['*'],
				} as any,
				{
					action: 'update',
					collection: 'directus_versions',
					fields: ['*'],
				} as any,
			],
		}),
	);

	const editorApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken(editorToken));

	const version = await editorApi.request(
		createContentVersion({
			collection: collections.articles,
			item: String(article.id),
			key: `readonly-test-${suffix}`,
			name: 'Read-only authorization test',
		}),
	);

	await editorApi.request(saveToContentVersion(version.id, { title: 'editor-reviewed draft title' }));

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
			Authorization: `Bearer ${attackerToken}`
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

	// The read-only attacker cannot publish directly because promotion checks collection update access.
	await expect(attackerApi.request(promoteContentVersion(version.id, 'unused-hash'))).rejects.toMatchObject({
		errors: [expect.objectContaining({ extensions: expect.objectContaining({ code: 'FORBIDDEN' }) })],
	});

	// An authorized editor can publish the poisoned delta. This models the downstream impact
	// if the editor promotes the version without noticing the attacker's injected change.
	const comparison = await editorApi.request(compareContentVersion(version.id));
	expect(comparison.current).toMatchObject({ title: 'attacker-controlled draft title' });
	await editorApi.request(promoteContentVersion(version.id, comparison.mainHash));

	const publishedArticle = await adminApi.request(readItem(collections.articles, article.id));

	expect(publishedArticle).toMatchObject({
		id: article.id,
		title: 'attacker-controlled draft title',
	});
});

test('read-only user can poison a restricted editor’s version and block promotion', async () => {
	const suffix = randomUUID();
	const editorToken = randomUUID();
	const attackerToken = randomUUID();

	const article = await adminApi.request(
		createItem(collections.articles, { title: 'original title', internal_note: 'protected note' }),
	);

	const editor = await adminApi.request(
		createUser({
			first_name: 'Restricted',
			last_name: 'Editor',
			email: `restricted-editor-${suffix}@example.com`,
			password: 'password',
			token: editorToken,
		}),
	);

	const editorPolicy = await adminApi.request(
		createPolicy({
			admin_access: false,
			app_access: false,
			name: `Restricted editor policy ${suffix}`,
			users: [{ user: editor.id }],
			permissions: [],
		}),
	);

	await adminApi.request(
		updatePolicy(editorPolicy.id, {
			permissions: [
				{ action: 'read', collection: collections.articles, fields: ['*'] } as any,
				{ action: 'update', collection: collections.articles, fields: ['title'] } as any,
				{ action: 'create', collection: 'directus_versions', fields: ['*'] } as any,
				{ action: 'read', collection: 'directus_versions', fields: ['*'] } as any,
				{ action: 'update', collection: 'directus_versions', fields: ['*'] } as any,
			],
		}),
	);

	const editorApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken(editorToken));

	const version = await editorApi.request(
		createContentVersion({
			collection: collections.articles,
			item: String(article.id),
			key: `restricted-test-${suffix}`,
			name: 'Restricted editor draft',
		}),
	);

	await editorApi.request(saveToContentVersion(version.id, { title: 'legitimate editor change' }));

	const attacker = await adminApi.request(
		createUser({
			first_name: 'Read-only',
			last_name: 'Version Attacker',
			email: `restricted-attacker-${suffix}@example.com`,
			password: 'password',
			token: attackerToken,
		}),
	);

	const attackerPolicy = await adminApi.request(
		createPolicy({
			admin_access: false,
			app_access: false,
			name: `Restricted read-only policy ${suffix}`,
			users: [{ user: attacker.id }],
			permissions: [],
		}),
	);

	await adminApi.request(
		updatePolicy(attackerPolicy.id, {
			permissions: [
				{ action: 'read', collection: collections.articles, fields: ['*'] } as any,
				{ action: 'read', collection: 'directus_versions', fields: ['*'] } as any,
			],
		}),
	);

	const attackerApi = createDirectus<Schema>(`http://localhost:${port}`).with(rest()).with(staticToken(attackerToken));

	// The attacker can save a field the editor is not authorized to update.
	await attackerApi.request(saveToContentVersion(version.id, { internal_note: 'attacker-injected protected note' }));

	const poisonedVersion = await editorApi.request(compareContentVersion(version.id));

	expect(poisonedVersion.current).toMatchObject({
		title: 'legitimate editor change',
		internal_note: 'attacker-injected protected note',
	});

	// The editor's field-level update policy now prevents publishing the entire version.
	await expect(editorApi.request(promoteContentVersion(version.id, poisonedVersion.mainHash))).rejects.toMatchObject({
		errors: [expect.objectContaining({ extensions: expect.objectContaining({ code: 'FORBIDDEN' }) })],
	});

	// Re-saving only the permitted field does not remove the attacker's key because save() merges deltas.
	await editorApi.request(saveToContentVersion(version.id, { title: 'legitimate editor change revised' }));

	const stillPoisoned = await editorApi.request(compareContentVersion(version.id));

	expect(stillPoisoned.current).toMatchObject({
		internal_note: 'attacker-injected protected note',
	});

	await expect(editorApi.request(promoteContentVersion(version.id, stillPoisoned.mainHash))).rejects.toMatchObject({
		errors: [expect.objectContaining({ extensions: expect.objectContaining({ code: 'FORBIDDEN' }) })],
	});
});

