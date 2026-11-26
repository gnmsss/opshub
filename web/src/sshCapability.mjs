// Display-only projection. This does not establish transport or authentication.
export function sshCapability({ mode, revision, confirmed = false, draft = false, uncertain = false } = {}) {
  const saved = mode === 'ssh' && confirmed === true && Number.isSafeInteger(revision) && revision > 0
  return {
    configuration: uncertain === true ? '提交结果尚未确认，可能已保存或删除' : draft === true ? '表单草稿尚未保存' : saved ? `配置已保存 · 版本 ${revision}` : '保存状态尚未确认',
    verification: '远程验证未启用',
    operations: '终端、文件操作、实时监控与远程执行不可用',
    evidence: '已保存的主机公钥仅为身份核对配置，不代表远端身份或凭据已验证。合成测试不代表真实连接或部署验收。',
  }
}
