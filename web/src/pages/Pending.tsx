import { Construction } from 'lucide-react'
import { Card, TopBar } from '@star/ui'

/** 迁移期间尚未改写的页面:引导到旧版界面继续使用。 */
export default function Pending({ title, legacy }: { title: string; legacy: string }) {
  return (
    <div className="mx-auto w-full max-w-3xl p-4 sm:p-6">
      <TopBar title={title} />
      <Card className="flex flex-col items-start gap-3 p-6">
        <Construction className="size-6 text-warning" />
        <h2 className="text-base font-semibold">新版界面还在迁移中</h2>
        <p className="text-sm text-muted">「{title}」页面尚未迁移到新版界面,可以先在旧版界面中使用,功能和数据完全相同。</p>
        <a className="text-sm font-medium text-accent hover:underline" href={legacy}>
          打开旧版「{title}」
        </a>
      </Card>
    </div>
  )
}
