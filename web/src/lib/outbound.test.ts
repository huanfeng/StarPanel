import { expect, it } from 'vitest'
import { DEFAULT_NETWORK, proxyOptions, proxyPayload } from './outbound'
import main from '../main.tsx?raw'

const proxy = { id: 'a1', name: '家用', scheme: 'socks5h', address: '192.168.1.2:1080', username: '', password_set: false }

it('代理选项含默认网络,已删除的选择会标出来', () => {
  expect(proxyOptions([proxy], '').map((o) => o.value)).toEqual([DEFAULT_NETWORK, 'a1'])
  expect(proxyOptions([proxy], 'gone').at(-1)).toEqual({ value: 'gone', label: '所选代理已删除' })
  expect(proxyOptions([proxy], 'a1')).toHaveLength(2)
})

it('未重新填写密码时不提交空密码', () => {
  const draft = { name: 'a', scheme: 'http', address: 'a:1', username: 'u', password: '' }
  expect(proxyPayload(draft, true)).not.toHaveProperty('password')
  expect(proxyPayload(draft, false)).toHaveProperty('password', '')
  expect(proxyPayload({ ...draft, password: 'x' }, true)).toHaveProperty('password', 'x')
})

// initTheme 会按当前图形重画标签页图标;不先设置就会变回 @star/ui 的默认图标
it('启动时先设置 StarPanel 图标再初始化主题', () => {
  const glyph = main.indexOf('setFaviconGlyph(BRAND_GLYPH)')
  expect(glyph).toBeGreaterThan(0)
  expect(glyph).toBeLessThan(main.indexOf('initTheme()'))
})
