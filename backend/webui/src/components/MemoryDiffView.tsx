import { useMemoryAuditDiff } from '../hooks/useMemoryLedger'

// The before→after text of one memory vault change (the note content a job wrote).
export default function MemoryDiffView({ entryId }: { entryId: string }) {
  const { data, isLoading, error } = useMemoryAuditDiff(entryId)

  if (isLoading) return <div className="px-4 py-3 text-sm text-gray-500 dark:text-gray-400">Loading changes…</div>
  if (error) return <div className="px-4 py-3 text-sm text-red-600 dark:text-red-400">Failed to load diff.</div>
  if (!data) return null
  if (!data.diff_available)
    return <div className="px-4 py-3 text-sm italic text-gray-500 dark:text-gray-400">{data.reason || 'No content recorded for this change.'}</div>
  if (!data.diff.trim())
    return <div className="px-4 py-3 text-sm italic text-gray-500 dark:text-gray-400">No textual change.</div>

  const lines = data.diff.split('\n')
  return (
    <pre className="m-3 overflow-x-auto rounded-md border border-gray-200 bg-gray-50 p-3 text-xs leading-relaxed dark:border-gray-700 dark:bg-gray-900">
      {lines.map((ln, i) => {
        let cls = 'text-gray-600 dark:text-gray-400'
        if (ln.startsWith('+++') || ln.startsWith('---')) cls = 'text-gray-400 dark:text-gray-500'
        else if (ln.startsWith('@@')) cls = 'text-cyan-600 dark:text-cyan-400'
        else if (ln.startsWith('+')) cls = 'text-green-700 bg-green-50 dark:bg-green-900/20 dark:text-green-300'
        else if (ln.startsWith('-')) cls = 'text-red-700 bg-red-50 dark:bg-red-900/20 dark:text-red-300'
        return <div key={i} className={`whitespace-pre-wrap break-words font-mono ${cls}`}>{ln || ' '}</div>
      })}
    </pre>
  )
}
