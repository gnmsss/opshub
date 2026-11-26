const serverSyntax = /^[0-9a-f]{16}(?![\s\S])/;
const projectSyntax = /^[a-z0-9][a-z0-9_-]{0,127}(?![\s\S])/;
const fields = ['observed','healthy','unhealthy','starting','not_running','unknown','excluded'];

function projectCounts(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const names = Object.hasOwn(value, 'probe_disabled') ? [...fields, 'probe_disabled'] : fields;
  if (names.some(k => !Object.hasOwn(value,k) || !Number.isSafeInteger(value[k]) || value[k] < 0)) return null;
  const d = Object.fromEntries(names.map(k => [k,value[k]]));
  if (d.observed !== d.healthy+d.unhealthy+d.starting+d.not_running+(d.probe_disabled ?? 0) ||
      d.observed+d.unknown > 12 || d.excluded > 175_000) return null;
  return d;
}

export async function readComposeHealth(server, project, signal, permits, fetcher = fetch) {
  if (typeof server !== 'string' || !serverSyntax.test(server) ||
      typeof project !== 'string' || !projectSyntax.test(project)) return { kind:'error' };
  const current = () => !signal.aborted && permits();
  if (!current()) return null;
  try {
    const reply = await fetcher('/api/servers/'+server+'/docker/compose-health/'+project, {
      method:'GET', signal, credentials:'same-origin', redirect:'error', cache:'no-store',
      headers:{Accept:'application/json'},
    });
    if (!current()) return null;
    if (reply.status === 404) return { kind:'unavailable' };
    if (reply.status !== 200) return { kind:'error' };
    const data = projectCounts(await reply.json());
    if (!current()) return null;
    return data ? { kind:'sample', data } : { kind:'error' };
  } catch {
    return current() ? { kind:'error' } : null;
  }
}
