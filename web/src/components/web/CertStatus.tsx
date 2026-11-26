import { Flex, Tag, Typography } from 'antd'
import dayjs from 'dayjs'

import type { Site } from '../../api'
import { certificateEvidence, CERT_OPERATION_WARNING } from '../../siteCertificateEvidence.mjs'

export function certificateDate(site: Site, withTime = false) {
  const { dateMs } = certificateEvidence(site)
  return dateMs === null ? '—' : dayjs(dateMs).format(withTime ? 'YYYY-MM-DD HH:mm Z' : 'YYYY-MM-DD')
}

export default function CertStatus({ site, now }: { site: Site; now?: number }) {
  const { registration, validity, operationWarning } = certificateEvidence(site, now)
  const mark = registration === 'none' ? '未记录证书' :
    registration === 'unknown' ? '证书登记状态未知' : '已登记证书'
  const expiry = {
    unknown: null,
    missing: '未记录到期时间',
    malformed: '到期时间记录无效',
    expired: '登记期限已过',
    near: '登记期限 30 天内将到',
    dated: '登记期限尚未到',
  }[validity]
  return (
    <Flex vertical gap={2} align="start">
      <Tag>{mark}</Tag>
      {expiry && <Tag color={validity === 'expired' ? 'error' : validity === 'near' ? 'warning' : 'default'}>{expiry}</Tag>}
      {operationWarning && <Typography.Text type="warning" style={{ fontSize: 12 }}>{CERT_OPERATION_WARNING}</Typography.Text>}
    </Flex>
  )
}
