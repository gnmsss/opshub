import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8')

test('Designer Batch 2 #1 (09-cron.png): Cron table truncates long command preview with ellipsis, maxWidth 340, and hover Tooltip', () => {
  const cron = read('../src/pages/Cron.tsx')
  assert.match(cron, /maxWidth:\s*340/)
  assert.match(cron, /ellipsis[\s\S]{0,160}maxWidth:\s*340/)
  assert.match(cron, /<Tooltip title=\{<span className="oh-mono"[\s\S]{0,120}fullCmd/)
})

test('Designer Batch 2 #2 (05-runtimes.png): Runtimes top language cards render BrandIcon instead of generic CodeOutlined', () => {
  const runtimes = read('../src/pages/Runtimes.tsx')
  assert.match(runtimes, /import BrandIcon from '\.\.\/components\/common\/BrandIcon'/)
  assert.match(runtimes, /<BrandIcon name=\{spec\.language\}/)
  assert.doesNotMatch(runtimes, /CodeOutlined/)
})

test('Designer Batch 2 #3 (06b-databases-sql-redis-drawer.png): negative PG table row counts render as em-dash', () => {
  const dbTabs = read('../src/components/db/DatabaseWorkbenchTabs.tsx')
  assert.match(dbTabs, /t\.rows\s*<\s*0\s*\?\s*'—'\s*:\s*t\.rows/)
})

test('Designer Batch 2 #4 (08-apps.png): App Store cards pass category to BrandIcon using only semantic Design System tokens', () => {
  const apps = read('../src/pages/Apps.tsx')
  const brand = read('../src/components/common/BrandIcon.tsx')
  assert.match(apps, /<BrandIcon name=\{a\.name\} category=\{a\.category\} size=\{34\} \/>/)
  assert.match(brand, /normalizeCategoryKey/)
  assert.match(brand, /cat_storage/)
  assert.match(brand, /cat_devtools/)
  assert.match(brand, /cat_web/)
  assert.match(brand, /cat_monitor/)
  // Zero hardcoded hex or rgba colors inside BrandIcon
  assert.doesNotMatch(brand, /#[0-9a-fA-F]{3,8}\b/)
  assert.doesNotMatch(brand, /rgba?\(/)
})

test('PM-UI-06 (10a-backups.png): Backups records table maps site kind to 整站', () => {
  const backups = read('../src/pages/Backups.tsx')
  assert.match(backups, /site:\s*'整站'/)
  assert.match(backups, /KIND_LABEL\[r\.kind\]\s*\?\?\s*r\.kind/)
})

test('PM-UI-08 (07b-docker-compose.png): ComposeView removes standalone legacy disclaimer and keeps concise column Tooltip', () => {
  const compose = read('../src/components/docker/ComposeView.tsx')
  assert.doesNotMatch(
    compose,
    /这里只显示已观察到的容器，不代表配置声明的服务、预期副本、健康状态或服务已就绪。/,
  )
  assert.match(compose, /<Tooltip title="[^"]*已观察到的容器[^"]*">[\s\S]{0,80}<span>已观察容器<\/span>/)
})
