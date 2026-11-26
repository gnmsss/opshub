const serverID = /^[0-9a-f]{16}(?![\s\S])/;
const projectName = /^[a-z0-9][a-z0-9_-]{0,127}(?![\s\S])/;
const maxProjects = 100;

export function validateComposeReceipts(value, target) {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 3 ||
      value.server_id !== target || !serverID.test(target) ||
      !Array.isArray(value.unresolved_projects) || value.unresolved_projects.length > maxProjects ||
      typeof value.truncated !== 'boolean' || (value.truncated && value.unresolved_projects.length !== maxProjects)) {
    throw new Error('Compose 回执格式无效');
  }
  const names = value.unresolved_projects;
  if (names.some((name, i) => typeof name !== 'string' || !projectName.test(name) ||
      (i > 0 && names[i - 1] >= name))) {
    throw new Error('Compose 回执格式无效');
  }
  return { projects: [...names], truncated: value.truncated };
}

// Never display a previous target/generation while the next effect is pending.
export function currentComposeReceiptState(server, generation, result) {
  return result?.server === server && result.generation === generation ? result : { state: 'loading' };
}

export async function readComposeReceipts(target, signal, fetcher = globalThis.fetch, timeoutMs = 10000) {
  if (!serverID.test(target)) throw new Error('Compose 服务器标识无效');
  return readComposeResult(`/api/servers/${target}/docker/compose/receipts`, signal, fetcher, timeoutMs,
    (data) => ({ state: 'ready', ...validateComposeReceipts(data, target) }));
}

async function readComposeResult(path, signal, fetcher, timeoutMs, parse) {
  const controller = new AbortController();
  let stopWaiting;
  const canceled = new Promise((_, reject) => { stopWaiting = reject; });
  const stop = () => {
    controller.abort();
    stopWaiting(new Error('Compose 回执读取取消或超时'));
  };
  const timer = setTimeout(stop, timeoutMs);
  signal?.addEventListener('abort', stop, { once: true });
  if (signal?.aborted) stop();
  try {
    const work = async () => {
      if (controller.signal.aborted) throw new Error('Compose 回执读取已取消');
      const response = await fetcher(path, {
        method: 'GET', credentials: 'same-origin', cache: 'no-store', signal: controller.signal,
      });
      if (response.status === 401 || response.status === 403) return { state: 'denied' };
      if (response.status === 404) return { state: 'missing' };
      if (!response.ok) throw new Error('Compose 回执读取失败');
      const data = await response.json();
      if (controller.signal.aborted) throw new Error('Compose 回执读取已取消');
      return parse(data);
    };
    return await Promise.race([work(), canceled]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
  }
}

const actions = new Set(['up', 'down', 'start', 'stop', 'restart', 'update']);
const exactAuditID = /^[1-9][0-9]{0,18}(?![\s\S])/;
const composeAuditPattern = 'POST /api/servers/{id}/docker/compose/{project}/{action}';

export function composeAuditReceiptLink(entry) {
  if (entry?.action !== composeAuditPattern || !Number.isSafeInteger(entry.id) ||
      entry.id <= 0 || typeof entry.target !== 'string') return null;
  const [server, project, action, ...extra] = entry.target.split(' / ');
  if (!serverID.test(server) || !projectName.test(project) || !actions.has(action) || extra.length) return null;
  return `/servers/${server}?tab=compose-receipts&compose_attempt=${entry.id}`;
}

export async function readExactComposeReceipt(target, audit, signal, fetcher = globalThis.fetch, timeoutMs = 10000) {
  if (typeof target !== 'string' || !serverID.test(target) ||
      typeof audit !== 'string' || !exactAuditID.test(audit)) {
    return { state: 'missing' };
  }
  return readComposeResult(`/api/servers/${target}/docker/compose/receipts/${audit}`, signal, fetcher, timeoutMs, (data) => {
    if (!data || typeof data !== 'object' || Object.keys(data).length !== 5 ||
        data.server_id !== target || data.audit_id !== audit ||
        typeof data.project !== 'string' || !projectName.test(data.project) ||
        !actions.has(data.action) || (data.status !== 'completed' && data.status !== 'unresolved')) {
      throw new Error('Compose 回执与请求不匹配');
    }
    return { state: data.status, project: data.project, action: data.action };
  });
}
