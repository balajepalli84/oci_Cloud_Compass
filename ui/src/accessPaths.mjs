// OCIDs identify the same entity across the independently collected PA rules.
export function indexAccess(profiles) {
  const byId = new Map();
  const linked = new Map();
  for (const profile of profiles) {
    byId.set(profile.id, profile);
    for (const grant of profile.grants || []) {
      for (const id of [grant.policy_id, grant.group_ocid]) {
        if (!id || id === profile.id) continue;
        if (!linked.has(id)) linked.set(id, new Map());
        linked.get(id).set(profile.id, profile);
      }
    }
  }
  return {byId, linked};
}
