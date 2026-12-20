import { expect, it } from 'vitest'
import { findNativeDialogs, findNativeTitles } from '@star/ui/test-guards'

// Star 系列界面规则:不用浏览器原生对话框,不用原生 title 提示(见 AGENTS.md)
const files = import.meta.glob('/src/**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>

it('不使用原生对话框与原生 title 提示', () => {
  expect(findNativeDialogs(files)).toEqual([])
  expect(findNativeTitles(files)).toEqual([])
})

it('扫描确实读到了源码', () => {
  expect(Object.keys(files).length).toBeGreaterThan(5)
})
