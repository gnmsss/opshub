import { Button, Drawer, Empty, Flex, Typography } from 'antd'
import dayjs from 'dayjs'

import { useTaskStream } from '../../contexts/TaskStreamContext'
import StatusPill from './StatusPill'

export default function TaskStreamDrawer() {
  const { tasks, drawerOpen, setDrawerOpen, clearFinished } = useTaskStream()
  const hasFinished = tasks.some((t) => t.status !== 'running')

  return (
    <Drawer
      title="后台任务流"
      open={drawerOpen}
      onClose={() => setDrawerOpen(false)}
      width={400}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      extra={
        hasFinished && (
          <Button size="small" type="text" onClick={clearFinished}>
            清除已完成
          </Button>
        )
      }
    >
      {tasks.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description="暂无后台流式任务（镜像拉取、应用部署、备份执行会自动记录在此）"
        />
      ) : (
        <Flex vertical gap={10}>
          {tasks.map((t) => (
            <div
              key={t.id}
              style={{
                padding: '10px 12px',
                borderRadius: 8,
                background: 'var(--oh-bg-subtle)',
                border: '1px solid var(--oh-border)',
              }}
            >
              <Flex justify="space-between" align="center" gap={8}>
                <Typography.Text strong style={{ fontSize: 13 }}>
                  {t.title}
                </Typography.Text>
                <StatusPill
                  tone={t.status === 'running' ? 'brand' : t.status === 'success' ? 'ok' : 'err'}
                  label={t.status === 'running' ? '进行中' : t.status === 'success' ? '成功' : '失败'}
                />
              </Flex>
              {t.detail && (
                <div style={{ fontSize: 12, color: 'var(--oh-text-secondary)', marginTop: 4 }}>{t.detail}</div>
              )}
              <div className="oh-tabular" style={{ fontSize: 11, color: 'var(--oh-text-muted)', marginTop: 6 }}>
                开始于 {dayjs(t.startedAt).format('HH:mm:ss')}
                {t.finishedAt ? ` · 结束于 ${dayjs(t.finishedAt).format('HH:mm:ss')}` : ''}
              </div>
            </div>
          ))}
        </Flex>
      )}
    </Drawer>
  )
}
