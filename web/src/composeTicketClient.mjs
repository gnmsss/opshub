const CAPABILITY = '/api/docker/compose/ticket-capability';
const PREFIX = 'opshub.compose.ticket.v1.';
const ACTIONS = new Set(['up', 'start', 'stop', 'restart', 'update', 'down']);
const PHASES = new Set(['prepared', 'unresolved', 'completed', 'not_started']);
const validActor = (x) => typeof x === 'string' && /^[1-9][0-9]{0,18}(?![\s\S])/.test(x);
const validKey = (x) => typeof x === 'string' && /^[0-9a-f]{32}(?![\s\S])/.test(x);
const validScope = (x) => x && validActor(x.actor) &&
  typeof x.server === 'string' && /^[0-9a-f]{16}(?![\s\S])/.test(x.server) &&
  typeof x.project === 'string' && /^[a-z0-9][a-z0-9_-]{0,127}(?![\s\S])/.test(x.project) && ACTIONS.has(x.action);

function stop(message) { throw new Error(message); }
function endpoint(scope, attempt) {
  if (!validScope(scope)) stop('Compose 操作范围无法核验');
  return `/api/servers/${scope.server}/docker/compose/${scope.project}/${scope.action}/tickets${attempt ? '/attempt' : ''}`;
}

async function fetchResult(fetcher, url, options, signal, timeout) {
  const controller = new AbortController();
  let rejectWait;
  const canceled = new Promise((_, reject) => { rejectWait = reject; });
  const cancel = () => {
    controller.abort();
    rejectWait(new Error('Compose 请求取消或超时'));
  };
  const timer = setTimeout(cancel, timeout);
  signal?.addEventListener('abort', cancel, { once: true });
  if (signal?.aborted) cancel();
  try {
    const work = async () => {
      if (controller.signal.aborted) stop('已取消');
      const res = await fetcher(url, {
        credentials: 'same-origin', cache: 'no-store', signal: controller.signal, ...options,
      });
      if (!res.ok && res.status !== 409) return { status: res.status };
      const data = await res.json();
      if (controller.signal.aborted) stop('已取消');
      return { status: res.status, data };
    };
    return await Promise.race([work(), canceled]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
  }
}
export async function readComposeCapability(signal, fetcher = globalThis.fetch) {
  const { status, data } = await fetchResult(fetcher, CAPABILITY, { method: 'GET' }, signal, 10000);
  if (status !== 200 || !data || Object.keys(data).length !== 2 ||
      typeof data.enabled !== 'boolean' || !validActor(data.actor_id)) stop('无法确认 Compose 预览能力');
  return { enabled: data.enabled, actor: data.actor_id };
}
function normalizeStatus(data, includeTicket) {
  if (!data || Object.keys(data).length !== (includeTicket ? 4 : 3) ||
      !PHASES.has(data.phase) || !Number.isSafeInteger(data.first_use_until) || data.first_use_until <= 0 ||
      !Number.isSafeInteger(data.retained_until) || data.retained_until < 0 ||
      (['completed','not_started'].includes(data.phase) !== (data.retained_until > 0)) ||
      (includeTicket && (data.phase !== 'prepared' || !validKey(data.ticket)))) stop('Compose 票据响应无法核验');
  return { phase: data.phase };
}

export function storedComposeTicket(actor, storage) {
  if (!validActor(actor) || !storage) stop('浏览器无法持久保留 Compose 票据');
  const raw = storage.getItem(PREFIX+actor);
  if (raw === null) return null;
  if (raw.length > 512) stop('本地 Compose 票据无法核验');
  const entry = JSON.parse(raw);
  if (!validScope(entry) || entry.actor !== actor || !validKey(entry.ticket) || Object.keys(entry).length !== 5) {
    stop('本地 Compose 票据无法核验');
  }
  return { actor: entry.actor, server: entry.server, project: entry.project, action: entry.action, ticket: entry.ticket };
}
function same(a, b) {
  return a && b && a.actor===b.actor && a.server===b.server && a.project===b.project && a.action===b.action && a.ticket===b.ticket;
}
function withBrowserLock(actor, deps, callback) {
  if (!validActor(actor) || !deps.locks?.request) stop('浏览器未提供安全的 Compose 票据锁');
  return deps.locks.request(PREFIX+actor, { mode: 'exclusive', ifAvailable: true }, async (lock) => {
    if (!lock) stop('另一个标签页正在处理 Compose 票据');
    if (deps.signal?.aborted) stop('已取消');
    return callback();
  });
}
function headers(scope, ticket) {
  return { 'X-OpsHub-Compose-Actor': scope.actor, ...(ticket && { 'X-OpsHub-Compose-Ticket':ticket }) };
}
export function ticketBelongsToView(record, actor, server) {
  return record?.actor === actor && (!server || record.server === server);
}
export async function readSavedComposeTicket(record, deps) {
  const { status, data } = await fetchResult(deps.fetcher ?? globalThis.fetch, endpoint(record, true),
    { method:'GET', headers:headers(record, record.ticket) }, deps.signal, 10000);
  if (status===404) return { phase:'missing' };
  if (status!==200) stop('无法核对保存的 Compose 票据');
  return normalizeStatus(data, false);
}

// Only called from a fresh user action. Reopen/refresh uses readSavedComposeTicket
// exclusively, never this function. Exclusivity and durable write-readback happen
// before the only mutation POST; no automatic replay or legacy conversion.
export async function beginComposeTicket(scope, deps, published) {
  const record = await withBrowserLock(scope.actor, deps, async () => {
    if (storedComposeTicket(scope.actor, deps.storage)) stop('有一份已保存的 Compose 票据，请先核对');
    const { status, data } = await fetchResult(deps.fetcher ?? globalThis.fetch, endpoint(scope, false), {
      method:'POST', headers:{ ...headers(scope), 'Content-Type':'application/json' }, body:'{}',
    }, deps.signal, 10000);
    if (status!==201) stop('无法准备本次 Compose 票据，未请求执行');
    normalizeStatus(data, true);
    if (deps.signal?.aborted) stop('已取消，未请求执行');
    const next = { actor:scope.actor, server:scope.server, project:scope.project, action:scope.action, ticket:data.ticket };
    deps.storage.setItem(PREFIX+scope.actor, JSON.stringify(next));
    if (!same(storedComposeTicket(scope.actor, deps.storage), next)) stop('票据未能持久保存，未请求执行');
    return next;
  });
  published?.(record);
  const { status, data } = await fetchResult(deps.fetcher ?? globalThis.fetch, endpoint(record, true), {
    method:'POST', headers:{ ...headers(record, record.ticket), 'Content-Type':'application/json' }, body:'{}',
  }, deps.signal, 65*60*1000); // two existing Compose steps can each take 30 minutes
  if (status===404) return { phase:'missing' };
  if (status!==200 && status!==409) stop('操作回执未确认；仅核对，不要重发');
  return normalizeStatus(data, false);
}

// Reconfirm both mode and actor at the user's explicit action. A preview
// request never catches server/capability errors and downgrades to legacy.
export async function beginComposeByCapability(expected, target, deps, legacy, published) {
  const cap = await readComposeCapability(deps.signal, deps.fetcher);
  if (cap.actor !== expected.actor || cap.enabled !== expected.enabled || deps.signal?.aborted) {
    stop('Compose 能力或操作者已经改变，请重新核对后确认');
  }
  if (storedComposeTicket(cap.actor, deps.storage)) stop('已有一份 Compose 票据，请先核对');
  if (cap.enabled) {
    return beginComposeTicket({ ...target, actor:cap.actor }, deps, published);
  }
  return legacy(cap.actor);
}

export async function dismissConfirmedComposeTicket(record, deps) {
  return withBrowserLock(record.actor, deps, async () => {
    if (!same(storedComposeTicket(record.actor, deps.storage), record)) stop('已有不同的 Compose 票据');
    const latest = await readSavedComposeTicket(record, deps);
    if (deps.signal?.aborted || !['completed','not_started'].includes(latest.phase)) stop('目前不能关闭这份 Compose 票据');
    deps.storage.removeItem(PREFIX+record.actor);
    if (storedComposeTicket(record.actor,deps.storage)!==null) stop('浏览器未能关闭本地票据');
  });
}
