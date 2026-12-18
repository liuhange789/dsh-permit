import path from 'node:path'
import { createI18n } from './kit/i18n.js'
import { pluginDataDir, dshHome, profileDir } from './kit/paths.js'
import { assertReadAuthorized } from './kit/authorization.js'
import { statSafe } from './kit/fsx.js'
import { installedPlugins, readPluginManifest } from './kit/profile.js'
import { createLogger, registerCommand, registerTool } from './kit/host.js'
import { cardFor, scanPackage } from './core/scan.js'
import { auditProfile, blockedInstalled } from './core/audit.js'
import { BlockList } from './core/blocklist.js'
import { renderAudit, renderBlock, renderCard } from './core/render.js'
import { en, zh } from './i18n.js'

export const name = 'dsh-permit'
export const inject = ['tools', 'commands']

const DEFAULT_CONFIG = {
  profile: 'web',
  locale: 'auto',
  dataDir: '',
}

export function apply(ctx, config = {}) {
  const settings = { ...DEFAULT_CONFIG, ...config }
  const t = createI18n({ en, zh }, { locale: settings.locale }).t
  const log = createLogger(ctx, name)
  const dataDir = settings.dataDir || pluginDataDir(name)
  const blocklist = new BlockList(dataDir)
  const disposers = []

  const resolveCard = async (nameOrDir, profileName, ...sources) => {
    const target = String(nameOrDir ?? '').trim()
    if (!target) throw new Error(t('empty'))
    const asPath = await statSafe(target)
    if (asPath?.isDirectory()) {
      await assertReadAuthorized(target, sources, {
        extraRoots: [dshHome(process.env)],
        deniedMessage: t('unauthorized'),
      })
      const manifest = await readPluginManifest(target)
      const scan = await scanPackage(target)
      if (!scan.files) throw new Error(t('noCode', { name: manifest?.name ?? target }))
      return {
        packageName: manifest?.name ?? path.basename(target),
        version: manifest?.version ?? null,
        description: manifest?.description ?? '',
        scan,
      }
    }
    const plugins = await installedPlugins(profileName)
    const plugin =
      plugins.find((item) => item.packageName === target) ??
      plugins.find((item) => item.packageName.toLowerCase() === target.toLowerCase()) ??
      plugins.find((item) => item.packageName.split('/').pop() === target)
    if (!plugin) {
      throw new Error(t('notFound', { name: target, profile: profileName, installed: plugins.map((item) => item.packageName).join(', ') || '—' }))
    }
    const card = await cardFor(plugin)
    if (!card.scan.files) throw new Error(t('noCode', { name: plugin.packageName }))
    card.blocked = await blocklist.has(plugin.packageName)
    return card
  }

  const audit = async (profileName, options = {}) => {
    await assertReadAuthorized(profileDir(profileName), [ctx], {
      extraRoots: [dshHome(process.env)],
      deniedMessage: t('unauthorized'),
    })
    const blocked = (await blocklist.list()).map((entry) => entry.name)
    const result = await auditProfile(profileName, process.env, {
      blocked,
      bundlesOnly: options.bundlesOnly !== false,
    })
    if (options.bundlesOnly === false) {
      const all = await auditProfile(profileName, process.env, { blocked, bundlesOnly: false })
      return { ...all, missing: blockedInstalled(all, blocked) }
    }
    log.info(`audit ${profileName}: ${result.rows.length} plugins`)
    return { ...result, missing: blockedInstalled(result, blocked) }
  }

  const block = async (name, reason, action) => {
    const target = String(name ?? '').trim()
    if (action === 'list' || !target) return renderBlock('list', await blocklist.list(), t)
    if (action === 'remove') {
      const removed = await blocklist.remove(target)
      if (!removed) throw new Error(t('blockMissing', { name: target }))
      return renderBlock('remove', { name: target }, t)
    }
    const entry = await blocklist.add(target, reason)
    log.info(`blocked ${target}`)
    return renderBlock('add', entry, t)
  }

  disposers.push(
    registerCommand(ctx, {
      name: 'permit',
      description: 'Capability card for one plugin: files it reads or writes, keys it reads, hosts it calls, whether it spawns processes.',
      input: '<package|dir>',
      handler: async (raw, invocation) => {
        if (!raw) return t('usage')
        return renderCard(await resolveCard(raw, settings.profile, ctx, invocation), t)
      },
    }),
  )

  disposers.push(
    registerCommand(ctx, {
      name: 'permit-audit',
      description: 'Capability audit of every plugin installed in a profile, riskiest first.',
      input: '[profile] [--all]',
      handler: async (raw) => {
        const tokens = raw.split(/\s+/).filter(Boolean)
        const profile = tokens.find((token) => !token.startsWith('--')) ?? settings.profile
        const all = tokens.includes('--all')
        return renderAudit(await audit(profile, { bundlesOnly: !all }), t, { bundlesOnly: all ? false : true })
      },
    }),
  )

  disposers.push(
    registerCommand(ctx, {
      name: 'permit-block',
      description: 'Add, remove or list packages on your local block list.',
      input: '<package> [reason] | --remove <package> | --list',
      handler: async (raw) => {
        const tokens = raw.split(/\s+/).filter(Boolean)
        if (!tokens.length || tokens.includes('--list')) return block(null, null, 'list')
        const remove = tokens.includes('--remove')
        const rest = tokens.filter((token) => token !== '--remove')
        const [name, ...reasonParts] = rest
        return block(name, reasonParts.join(' '), remove ? 'remove' : 'add')
      },
    }),
  )

  disposers.push(
    registerTool(ctx, {
      name: 'permit_card',
      description:
        'Before installing a plugin, show what it can touch: files it reads or writes, environment keys it reads, hosts it calls, whether it spawns processes, with file:line evidence from the shipped code. Accepts an installed package name or a directory. Static analysis only — it never runs the plugin. Use when the user asks whether a plugin is safe or what it accesses.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          target: { type: 'string', description: 'Installed package name, or a directory containing package.json' },
          profile: { type: 'string', description: 'Profile to look in for installed packages, default web' },
        },
        required: ['target'],
      },
      async execute(args, exec) {
        const card = await resolveCard(args.target, args.profile ?? settings.profile, ctx, exec)
        return renderCard(card, t)
      },
    }),
  )

  disposers.push(
    registerTool(ctx, {
      name: 'permit_audit',
      description:
        'Audit every plugin installed in a profile and rank them by capability risk: who can write or delete files, spawn processes, call the network or read secrets. Also flags packages that are on the local block list but still installed. Use when the user asks "what can my plugins actually do".',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          profile: { type: 'string', description: 'Profile name, default web' },
          includeUnmounted: { type: 'boolean', description: 'Also list packages that never mount a bundle patch' },
        },
      },
      async execute(args) {
        const includeUnmounted = args.includeUnmounted === true
        return renderAudit(await audit(args.profile ?? settings.profile, { bundlesOnly: !includeUnmounted }), t, { bundlesOnly: includeUnmounted })
      },
    }),
  )

  disposers.push(
    registerTool(ctx, {
      name: 'permit_block',
      description:
        'Manage the local block list of package names the user never wants installed silently. Actions: add (default), remove, list. The list lives in the plugin data directory and is checked by permit_audit and permit_card.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          action: { type: 'string', enum: ['add', 'remove', 'list'], description: 'Default add' },
          packageName: { type: 'string', description: 'Package name, required for add and remove' },
          reason: { type: 'string', description: 'Why it is blocked, shown in the list' },
        },
      },
      async execute(args) {
        const action = args.action ?? 'add'
        if (action === 'list') return block(null, null, 'list')
        return block(args.packageName, args.reason, action)
      },
    }),
  )

  return () => {
    for (const dispose of disposers) {
      try {
        dispose?.()
      } catch {
        // Disposal is best effort.
      }
    }
  }
}
