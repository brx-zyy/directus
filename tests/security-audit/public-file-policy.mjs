export async function grantPublicFilePolicy(request, headers) {
  const policy = await request('/policies', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'Security Audit Public File Probe',
      icon: 'public',
      admin_access: false,
      app_access: false,
    }),
  });
  if (![200, 201].includes(policy.response.status)) {
    throw new Error('Public policy creation failed: ' + policy.text);
  }
  const id = policy.body?.data?.id;
  if (!id) throw new Error('Public policy id missing');

  const access = await request('/access', {
    method: 'POST',
    headers,
    body: JSON.stringify({ policy: id, role: null }),
  });
  if (![200, 201].includes(access.response.status)) {
    throw new Error('Public access assignment failed: ' + access.text);
  }

  const permissions = await request('/permissions', {
    method: 'POST',
    headers,
    body: JSON.stringify([
      { policy: id, collection: 'directus_files', action: 'read', permissions: { id: { _eq: '00000000-0000-0000-0000-000000000000' } }, validation: null, presets: null, fields: ['*'] },
      { policy: id, collection: 'directus_files', action: 'update', permissions: {}, validation: null, presets: null, fields: ['*'] },
    ]),
  });
  if (![200, 201].includes(permissions.response.status)) {
    throw new Error('Public file permissions creation failed: ' + permissions.text);
  }
  return id;
}
