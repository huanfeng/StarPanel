import { describe, expect, it } from 'vitest'
import { parsePattern, pickedIndex } from './ddns'

describe('地址匹配规则', () => {
  it('网段、单个地址与 IPv6 接口 ID', () => {
    expect(parsePattern('2001:db8::/32')!.test('2001:db8:5::1')).toBe(true)
    expect(parsePattern('2001:db8::/32')!.test('2001:db9::1')).toBe(false)
    expect(parsePattern('203.0.113.0/24')!.test('203.0.113.9')).toBe(true)
    expect(parsePattern('203.0.113.0/24')!.test('203.0.114.9')).toBe(false)
    expect(parsePattern('::1234')!.test('2001:db8:1::1234')).toBe(true)
    expect(parsePattern('::1234')!.test('2001:db8:1::1:1234')).toBe(false)
    expect(parsePattern('198.51.100.7')!.test('198.51.100.7')).toBe(true)
    expect(parsePattern('::1234')!.family).toBe('ipv6')
  })
  it('拒绝无效规则', () => {
    for (const bad of ['example.com', '::', '2001:db8::/129', '1.2.3.4/33', '1::2::3', '']) expect(parsePattern(bad)).toBeNull()
  })
  it('按选择方式算出会采用的地址', () => {
    const list = [{ address: '2001:db8:1::1234' }, { address: '2001:db8:2::1234' }, { address: '2001:db8:1::9999', flag: 'temporary' }]
    expect(pickedIndex(list, 'smart', 1, [], 'ipv6')).toBe(0)
    expect(pickedIndex(list, 'index', 2, [], 'ipv6')).toBe(1)
    expect(pickedIndex(list, 'index', 4, [], 'ipv6')).toBe(-1)
    expect(pickedIndex(list, 'match', 1, ['::9999'], 'ipv6')).toBe(2)
    expect(pickedIndex(list, 'match', 1, ['203.0.113.0/24'], 'ipv6')).toBe(0)
    expect(pickedIndex(list, 'match', 1, ['::abcd'], 'ipv6')).toBe(-1)
  })
})
