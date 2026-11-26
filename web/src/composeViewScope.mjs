const serverKey = /^[0-9a-f]{16}(?![\s\S])/;
const projectKey = /^[a-z0-9][a-z0-9_-]{0,127}(?![\s\S])/;

const containerKey = /^[a-zA-Z0-9_-]{1,128}(?![\s\S])/;
const states = new Map([
  ['created', '已创建'], ['running', '运行中'], ['paused', '已暂停'],
  ['restarting', '重启中'], ['removing', '删除中'], ['exited', '已退出'], ['dead', '已终止'],
]);

export function isComposeViewTarget(server) {
  return server === undefined || (typeof server === 'string' && serverKey.test(server));
}

export function composeViewKey(server) {
  return server === undefined ? 'fleet' : `server:${server}`;
}

const projectStatuses = new Set(['running', 'partial', 'stopped']);

function projectOverview(server, data) {
  const invalid = () => { throw new Error('Compose 总览范围或数据无法核验'); };
  if (!isComposeViewTarget(server) || !Array.isArray(data?.servers) || !Array.isArray(data.containers)) invalid();
  const sources = new Map();
  let readable = 0;
  for (const row of data.servers) {
    const id = row?.id;
    if (typeof id !== 'string' || !serverKey.test(id) || sources.has(id) ||
        (server !== undefined && id !== server) || typeof row.name !== 'string' ||
        typeof row.online !== 'boolean' || typeof row.docker !== 'boolean' ||
        (row.error !== undefined && typeof row.error !== 'string') || (!row.online && row.docker)) invalid();
    const available = row.online && row.docker && !row.error;
    if (available) readable++;
    sources.set(id, { available, name: row.name });
  }
  if (server !== undefined && !sources.has(server)) invalid();
  const containers = [];
  const seen = new Set();
  let unsupported = 0;
  for (const row of data.containers) {
    const source = sources.get(row?.server_id);
    if (!source) invalid();
    if (!source.available) continue;
    if (typeof row.id !== 'string' || !containerKey.test(row.id) || typeof row.name !== 'string') invalid();
    const key = row.server_id + '/' + row.id;
    if (seen.has(key)) invalid();
    seen.add(key);
    if (row.project === undefined || row.project === '') continue;
    if (typeof row.project !== 'string' || !projectKey.test(row.project)) {
      unsupported++;
      continue;
    }
    const dir = row.labels?.['com.docker.compose.project.working_dir'];
    containers.push({
      id: row.id, name: row.name, server_id: row.server_id, server_name: source.name, project: row.project,
      service: typeof row.service === 'string' && row.service ? row.service : row.name,
      workingDir: typeof dir === 'string' ? dir : '',
      state: states.get(row.state) ?? '状态未知',
      running: row.state === 'running',
    });
  }
  let composeProjects;
  if (data.compose_projects !== undefined) {
    if (!Array.isArray(data.compose_projects)) invalid();
    composeProjects = [];
    const seenProjects = new Set();
    for (const row of data.compose_projects) {
      const source = sources.get(row?.server_id);
      if (!source) invalid();
      if (typeof row.name !== 'string' || !projectKey.test(row.name)) invalid();
      if (typeof row.work_dir !== 'string' || typeof row.compose_file !== 'string' ||
          typeof row.managed !== 'boolean' || !projectStatuses.has(row.status) ||
          !Number.isInteger(row.total) || row.total < 0 ||
          !Number.isInteger(row.running) || row.running < 0 || row.running > row.total ||
          (row.revision !== undefined && (!Number.isInteger(row.revision) || row.revision < 0))) invalid();
      const key = row.server_id + '/' + row.name;
      if (seenProjects.has(key)) invalid();
      seenProjects.add(key);
      if (!source.available) continue;
      composeProjects.push({
        server_id: row.server_id,
        server_name: source.name,
        name: row.name,
        workingDir: row.work_dir,
        composeFile: row.compose_file,
        managed: row.managed,
        status: row.status,
        total: row.total,
        running: row.running,
        revision: row.revision ?? 0,
      });
    }
  }
  const total = sources.size;
  const state = !total ? 'no_servers' : !readable ? 'unavailable' : readable === total ? 'complete' : 'partial';
  return composeProjects === undefined
    ? { state, readable, total, unsupported, containers }
    : { state, readable, total, unsupported, containers, composeProjects };
}

// A view incarnation owns every overview request and the right to start a
// new action. A matching server name alone does not revive an old lease.
export function createComposeViewScope(server) {
  let active = null;
  let current = null;
  let accepted = null;
  function clear() {
    current?.controller.abort();
    accepted = current = null;
  }
  function owns(lease) {
    return !!active && !!lease && current?.lease === lease && !lease.signal.aborted;
  }
  return {
    open() {
      clear();
      active = Symbol();
      return active;
    },
    close(incarnation) {
      if (active !== incarnation) return;
      active = null;
      clear();
    },
    begin() {
      if (!active) return null;
      clear();
      const controller = new AbortController();
      const lease = Object.freeze({ signal: controller.signal });
      current = { lease, controller };
      return lease;
    },
    owns,
    accept(lease, data) {
      if (!owns(lease)) return null;
      accepted = null;
      const snapshot = projectOverview(server, data);
      const keys = snapshot.containers.map((row) => row.server_id + '/' + row.project);
      if (Array.isArray(snapshot.composeProjects)) {
        for (const row of snapshot.composeProjects) {
          keys.push(row.server_id + '/' + row.name);
        }
      }
      accepted = new Set(keys);
      return snapshot;
    },
    permits(lease, target, project) {
      return owns(lease) && accepted?.has(`${target}/${project}`) === true;
    },
  };
}
