export function validNativePath(value) {
  return typeof value === 'string' && value.length <= 4096 && /^\/[A-Za-z0-9._/@+-]+$/.test(value) && !value.includes('..') && !value.endsWith('/') && !value.includes('//') && !value.split('/').includes('.')
}
export function nativeSetupFormConfig(values, baseDir = '/opt/opshub') {
  const config = { mode: 'native', base_dir: (baseDir || '/opt/opshub').replace(/\/+$/, ''), http_port: values.http_port, https_port: values.https_port }
  for (const key of ['nginx_bin', 'nginx_conf_dir']) {
    const value = values[key] ?? ''
    if (value !== '') { if (!validNativePath(value)) throw new Error('Nginx 路径必须为规范绝对路径，不能包含空白或 ..'); config[key] = value }
  }
  return config
}
