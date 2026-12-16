import { bullets, code, table, truncate } from '../kit/md.js'

const RISK_LABEL = { high: 'HIGH', medium: 'MEDIUM', low: 'LOW', none: 'NONE' }

/** One plugin's capability card, evidence attached. */
export function renderCard(card, t) {
  const scan = card.scan
  const lines = [`## ${card.packageName}${card.version ? `@${card.version}` : ''}`, '']
  lines.push(`${t('verdict')}: ${RISK_LABEL[scan.risk]} (${t('score', { score: scan.score })})`)
  lines.push(`${t('analysed', { files: scan.files, kb: Math.max(1, Math.round(scan.bytes / 1024)) })}`)
  if (card.description) lines.push('', truncate(card.description, 240))
  if (!scan.capabilities.length) {
    lines.push('', t('noCapabilities'))
  } else {
    lines.push('', `${t('capabilities')}:`)
    lines.push(bullets(scan.capabilities.map((item) => `${code(item.cap)} — ${item.label} (${item.count})`)))
    lines.push('', `${t('evidence')}:`)
    for (const item of scan.capabilities) {
      lines.push(`- ${code(item.cap)}`)
      for (const hit of item.evidence) {
        lines.push(`  - ${code(`${hit.file}:${hit.line}`)} ${truncate(hit.text, 140)}`)
      }
    }
  }
  if (scan.envKeys.length) lines.push('', `${t('envKeys')}: ${scan.envKeys.map((key) => code(key)).join(', ')}`)
  if (scan.hosts.length) lines.push('', `${t('hosts')}: ${scan.hosts.slice(0, 12).map((host) => code(host)).join(', ')}`)
  lines.push('', t('staticOnly'))
  return lines.join('\n')
}

/** Whole-profile audit: one row per installed plugin, riskiest first. */
export function renderAudit(audit, t, options = {}) {
  const lines = [t('auditHead', { count: audit.total, profile: audit.profileName })]
  const blocked = audit.rows.filter((row) => row.blocked)
  if (blocked.length) {
    lines.push('', t('auditBlocked', { count: blocked.length }))
    lines.push(bullets(blocked.map((row) => `${code(row.packageName)} — ${t('blockedInstalled')}`)))
  }
  if (!audit.rows.length) {
    lines.push('', t('auditEmpty'))
    return lines.join('\n')
  }
  lines.push('')
  lines.push(
    table(
      [t('col.package'), t('col.risk'), t('col.capabilities'), t('col.env'), t('col.hosts')],
      audit.rows.map((row) => [
        row.packageName,
        `${RISK_LABEL[row.risk]}${row.mounted ? '' : ` (${t('notMounted')})`}`,
        row.capabilities.length ? row.capabilities.join(', ') : '—',
        row.envKeys.length ? String(row.envKeys.length) : '—',
        row.hosts.length ? String(row.hosts.length) : '—',
      ]),
    ),
  )
  lines.push('', t('auditHint'))
  if (options.bundlesOnly === false) lines.push(t('auditAllHint'))
  return lines.join('\n')
}

/** Block list mutation result. */
export function renderBlock(action, entry, t) {
  if (action === 'list') {
    if (!entry.length) return t('blockEmpty')
    return [t('blockHead', { count: entry.length }), '', table([t('col.package'), t('col.reason'), t('col.at')], entry.map((item) => [item.name, truncate(item.reason || '—', 60), item.at ?? '—']))].join('\n')
  }
  if (action === 'add') return t('blockAdded', { name: entry.name }) + (entry.reason ? `\n${t('reason')}: ${entry.reason}` : '') + `\n\n${t('blockNext')}`
  return t('blockRemoved', { name: entry.name })
}
