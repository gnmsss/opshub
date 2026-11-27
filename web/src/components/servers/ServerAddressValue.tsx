import { Button, Flex, Popover, Tooltip, Typography } from 'antd'

export default function ServerAddressValue({ ips, hint }: { ips: string[]; hint: string }) {
  if (ips.length === 0) return <Tooltip title={hint}><Typography.Text type="secondary">-</Typography.Text></Tooltip>
  return (
    <Flex align="center" gap={4}>
      <Tooltip title={hint}>
        <Typography.Text className="oh-mono" copyable ellipsis>{ips[0]}</Typography.Text>
      </Tooltip>
      {ips.length > 1 && (
        <Popover trigger="click" content={(
          <Flex vertical gap={4}>
            {ips.map(ip => <Typography.Text className="oh-mono" key={ip} copyable>{ip}</Typography.Text>)}
          </Flex>
        )}>
          <Button type="link" size="small" aria-label="展开全部 IP 地址">+{ips.length - 1}</Button>
        </Popover>
      )}
    </Flex>
  )
}
