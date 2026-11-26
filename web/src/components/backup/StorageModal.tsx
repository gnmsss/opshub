import { useEffect, useState } from 'react'
import { App, Form, Input, Modal, Radio, Switch } from 'antd'

import { backupApi, type BackupStorage } from '../../api'
import FieldHint from '../common/FieldHint'

/** Create / edit a backup storage destination. S3 settings are tested on save. */
export default function StorageModal({
  open,
  storage,
  onClose,
}: {
  open: boolean
  storage: BackupStorage | null
  onClose: (saved: boolean) => void
}) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [saving, setSaving] = useState(false)
  const type = Form.useWatch('type', form) ?? 's3'

  useEffect(() => {
    if (!open) return
    form.resetFields()
    form.setFieldsValue(storage ?? { type: 's3', config: { path_style: false } })
  }, [open, storage, form])

  const submit = async () => {
    const v = await form.validateFields()
    setSaving(true)
    try {
      if (storage) await backupApi.updateStorage(storage.id, v)
      else await backupApi.createStorage(v)
      message.success('已保存（连接测试通过）')
      onClose(true)
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={open}
      title={storage ? '编辑存储' : '添加存储'}
      onCancel={() => onClose(false)}
      onOk={submit}
      confirmLoading={saving}
      okText="测试并保存"
      width={600}
      destroyOnHidden
    >
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
          <Input placeholder="如：阿里云 OSS 备份" />
        </Form.Item>
        <Form.Item name="type" label="类型">
          <Radio.Group
            optionType="button"
            disabled={!!storage}
            options={[
              { value: 's3', label: '对象存储（S3 兼容）' },
              { value: 'server', label: '服务器本地目录' },
            ]}
          />
        </Form.Item>
        {type === 'server' ? (
          <Form.Item
            name={['config', 'dir']}
            label="目录"
            extra="备份保存在被备份服务器自己的这个目录下。注意：服务器损坏时本地备份也会丢失，重要数据请同时备份到对象存储。"
            rules={[{ required: true }, { pattern: /^\//, message: '必须是绝对路径' }]}
          >
            <Input placeholder="/opt/opshub/backups" />
          </Form.Item>
        ) : (
          <>
            <Form.Item
              name={['config', 'endpoint']}
              label="Endpoint"
              rules={[{ required: true }]}
              extra={
                <FieldHint>
                  OSS: <code>https://oss-cn-hangzhou.aliyuncs.com</code> · COS:{' '}
                  <code>https://cos.ap-guangzhou.myqcloud.com</code> · S3: <code>https://s3.us-east-1.amazonaws.com</code> ·
                  MinIO 需开启路径风格
                </FieldHint>
              }
            >
              <Input placeholder="https://oss-cn-hangzhou.aliyuncs.com" />
            </Form.Item>
            <Form.Item name={['config', 'bucket']} label="Bucket" rules={[{ required: true }]}>
              <Input />
            </Form.Item>
            <Form.Item name={['config', 'region']} label="Region（可选）">
              <Input placeholder="如 cn-hangzhou、us-east-1" />
            </Form.Item>
            <Form.Item name={['config', 'access_key']} label="AccessKey ID" rules={[{ required: true }]}>
              <Input autoComplete="off" />
            </Form.Item>
            <Form.Item
              name={['config', 'secret_key']}
              label="AccessKey Secret"
              rules={[{ required: !storage?.secret_key_set }]}
              extra={storage?.secret_key_set ? '已保存（加密存储）。留空表示不修改。' : '加密后保存'}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
            <Form.Item name={['config', 'prefix']} label="路径前缀（可选）">
              <Input placeholder="opshub/backups" />
            </Form.Item>
            <Form.Item name={['config', 'path_style']} label="路径风格访问（MinIO 等需要开启）" valuePropName="checked">
              <Switch />
            </Form.Item>
          </>
        )}
      </Form>
    </Modal>
  )
}
