import { Badge, Tooltip } from '@star/ui'

/** 侧栏标题旁的版本徽章:只显示版本号;开发版用提醒色,悬停看完整版本 */
export function VersionBadge({ version }: { version: string }) {
  const [release, dev] = version.split(/-(.*)/)
  return (
    <Tooltip content={dev ? `开发版 ${version}` : `版本 ${version}`}>
      <Badge tone={dev ? 'warning' : 'neutral'} className="shrink-0">
        v{release}
      </Badge>
    </Tooltip>
  )
}
