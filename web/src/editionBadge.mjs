// Build identity is display-only. Entitlement and feature gates keep using edition.
export function editionBadge(edition, buildEdition) {
  if (edition === 'ee') return { label: '✦ EE', tone: 'ee', unlicensed: false, hint: '企业版已授权' }
  if (buildEdition === 'ee') return { label: 'EE · 未授权', tone: 'warn', unlicensed: true, hint: 'EE 构建尚未获得有效授权；前往「设置 → 版本、更新与授权」导入 .lic 企业授权文件。当前配额与功能按 CE 授权执行。' }
  return { label: 'CE', tone: 'ok', unlicensed: false, hint: '社区版' }
}
