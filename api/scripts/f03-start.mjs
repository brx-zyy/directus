import { DIRECTUS_CORE_LICENSE } from '@directus/license';
import { getEntitlementManager } from '../dist/license/entitlements/manager.js';
import { startServer } from '../dist/server.js';

// Start the unmodified Directus server first so its license initialization is complete.
await startServer();

// Test-only license fixture. This enables row-level rules in the disposable CI instance;
// it does not patch permission evaluation, REST authorization, or TUS handlers.
const testEntitlements = structuredClone(DIRECTUS_CORE_LICENSE.entitlements);
testEntitlements.custom_permission_rules_enabled.override = true;
getEntitlementManager().setEntitlements(testEntitlements);
console.log('F03 TEST FIXTURE: custom permission rules enabled for isolated runtime');
