import { installedPlugins, isDshBundle, readProfile } from '../kit/profile.js'
import { scanPackage } from './scan.js'

const RISK_RANK = { high: 0, medium: 1, low: 2, none: 3 }

/**
 * Audit every plugin in a profile. Each row is the same verdict a card would
 * give, so the audit can answer "which of my installed plugins can delete files
 * or call the network" without opening one card at a time.
 */
export async function auditProfile(profileName, env = process.env, options = {}) {
  const profile = await readProfile(profileName, env)
  const plugins = await installedPlugins(profileName, env)
  const blocked = new Set(options.blocked ?? [])
  const rows = []
  for (const plugin of plugins) {
    if (options.bundlesOnly && !isDshBundle(plugin.manifest)) continue
    const scan = await scanPackage(plugin.dir)
    rows.push({
      packageName: plugin.packageName,
      version: plugin.manifest.version ?? null,
      mounted: isDshBundle(plugin.manifest),
      blocked: blocked.has(plugin.packageName),
      risk: scan.risk,
      score: scan.score,
      capabilities: scan.capabilities.map((item) => item.cap),
      envKeys: scan.envKeys,
      hosts: scan.hosts,
      files: scan.files,
    })
  }
  rows.sort((a, b) => {
    if (a.blocked !== b.blocked) return a.blocked ? -1 : 1
    return (RISK_RANK[a.risk] ?? 9) - (RISK_RANK[b.risk] ?? 9) || a.packageName.localeCompare(b.packageName)
  })
  return { profileName, profile, rows, total: rows.length }
}

/** Which blocked packages are actually installed right now. */
export function blockedInstalled(audit, blockedNames) {
  const installed = new Set(audit.rows.map((row) => row.packageName))
  return blockedNames.filter((name) => installed.has(name))
}
