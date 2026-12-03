import { DIRECTUS_CORE_LICENSE } from '@directus/license';
import { getEntitlementManager } from '../dist/license/entitlements/manager.js';

// Test-only license fixture: enable the feature whose enforcement is under test.
// This changes entitlement configuration only; permission evaluation and both
// upload/REST request handlers remain the built Directus implementation.
const testEntitlements = structuredClone(DIRECTUS_CORE_LICENSE.entitlements);
testEntitlements.custom_permission_rules_enabled.override = true;
getEntitlementManager().setEntitlements(testEntitlements);

const { startServer } = await import('../dist/server.js');
await startServer();
