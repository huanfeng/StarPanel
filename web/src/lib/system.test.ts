import { describe, expect, it } from 'vitest'
import { formatPercent, formatRate, lastMinutes, mergeSamples, rangeStats, sampleLabel, scaleBytes, type Sample } from './system'

const s = (sec: number, cpu = 0): Sample => ({
  at: new Date(Date.UTC(2026, 0, 2, 3, 0, sec)).toISOString(),
  cpu,
  heap: 1,
  go_memory: 1,
  goroutines: 1,
  connections: 0,
  in_rate: 0,
  out_rate: 0,
})

describe('system', () => {
  it('merges incremental samples without duplicates and keeps the newest', () => {
    const merged = mergeSamples([s(0), s(5)], [s(5), s(10), s(15)], 3)
    expect(merged.map((x) => x.at)).toEqual([s(5), s(10), s(15)].map((x) => x.at))
    expect(mergeSamples(merged, [], 3)).toBe(merged)
  })
  it('filters by range and computes avg/peak', () => {
    const all = [s(0, 10), s(30, 20), s(59, 60)]
    expect(lastMinutes(all, 0.5)).toHaveLength(2)
    expect(rangeStats(all, (x) => x.cpu)).toEqual({ avg: 30, peak: 60 })
    expect(rangeStats([], (x) => x.cpu)).toEqual({ avg: 0, peak: 0 })
  })
  it('formats', () => {
    expect(sampleLabel(s(7).at)).toMatch(/^\d\d-\d\d \d\d:\d\d:07$/)
    expect(formatPercent(3.456)).toBe('3.5%')
    expect(formatPercent(42.6)).toBe('43%')
    expect(formatRate(512)).toBe('512 B/s')
    expect(formatRate(1536)).toBe('1.50 KB/s')
  })
})

describe('scaleBytes', () => {
  it('picks one unit for all values so ticks stay round and short', () => {
    const r = scaleBytes([70 * 1024 * 1024, 30 * 1024 * 1024], ['B', 'KB', 'MB', 'GB'])
    expect(r.unit).toBe('MB')
    expect(r.values).toEqual([70, 30])
    expect(r.format(25)).toBe('25 MB')
    expect(r.format(2.5)).toBe('2.5 MB')
    expect(scaleBytes([0, 0], ['B/s', 'KB/s']).unit).toBe('B/s')
  })
})
