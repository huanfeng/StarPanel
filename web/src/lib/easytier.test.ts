import { expect, it } from 'vitest'
import { peerRoute, peersWithNetworks, randomSecret, toLines, type NetworkStatus } from './easytier'

it('随机密钥长度正确且不重复', () => {
  expect(randomSecret()).toMatch(/^[A-Za-z2-9]{32}$/)
  expect(randomSecret()).not.toBe(randomSecret())
})

it('按行拆分时忽略空行和首尾空白', () => {
  expect(toLines(' tcp://a:1 \r\n\n udp://b:2')).toEqual(['tcp://a:1', 'udp://b:2'])
})

it('显示连接方式', () => {
  expect(['Local', 'p2p', 'relay(2)', '其他'].map(peerRoute)).toEqual(['本机', '直连', '中转(2 跳)', '其他'])
})

it('合并节点与共享网段,没有数据时为空', () => {
  const status = {
    peers: [{ hostname: 'home', ipv4: '10.1.1.2' }],
    routes: [{ hostname: 'home', ipv4: '10.1.1.2/24', proxy_cidrs: '192.168.1.0/24' }],
    connectors: null,
  } as unknown as NetworkStatus
  expect(peersWithNetworks(status)[0]!.networks).toBe('192.168.1.0/24')
  expect(peersWithNetworks({ peers: null, routes: null, connectors: null })).toEqual([])
})
