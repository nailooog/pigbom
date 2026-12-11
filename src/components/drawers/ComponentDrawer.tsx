import { useCallback, useMemo } from 'react'
import { useI18n } from '@/i18n'
import { EcosystemIcon, PackageIcon } from '@/icons'
import { useAppStore } from '@/state/app-store'
import type { ComponentGraph } from '@/utils/derive'
import { componentLicenseLabels, componentRegistryUrl } from '@/utils/ecosystems'
import { safeHttpUrl } from '@/utils/url'
import { truncateMiddle } from '@/utils/format'
import { Drawer } from '@/components/ui/Overlay'
import { CopyButton, IconSlot, SeverityPill } from '@/components/ui/primitives'
import {
  ChevronRightIcon,
  ExternalLinkIcon,
  LinkIcon,
  ShieldIcon,
} from '@/components/ui/icons'

function Section({
  title,
  count,
  children,
}: {
  title: string
  count?: number
  children: React.ReactNode
}) {
  return (
    <section className="detail-section">
      <div className="detail-section__head">
        <h3 className="detail-section__title">{title}</h3>
        {count !== undefined ? <span className="detail-section__count">{count}</span> : null}
      </div>
      {children}
    </section>
  )
}

function Kv({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="kv">
      <span className="kv__label">{label}</span>
      <span className="kv__value">{children}</span>
    </div>
  )
}

export function ComponentDrawer({
  graph,
  componentRef,
  onClose,
}: {
  graph: ComponentGraph
  componentRef: string
  onClose: () => void
}) {
  const { t, formatNumber } = useI18n()
  const openComponent = useAppStore((state) => state.openComponent)
  const openVulnerability = useAppStore((state) => state.openVulnerability)

  const component = graph.byRef.get(componentRef)
  const dependencies = useMemo(
    () => (graph.children.get(componentRef) ?? []).map((ref) => graph.byRef.get(ref)).filter((entry) => entry !== undefined),
    [graph, componentRef],
  )
  const dependents = useMemo(
    () => (graph.dependents.get(componentRef) ?? []).map((ref) => graph.byRef.get(ref)).filter((entry) => entry !== undefined),
    [graph, componentRef],
  )
  const matches = graph.matchesByRef.get(componentRef) ?? []

  const handleOpenComponent = useCallback((ref: string) => openComponent(ref), [openComponent])
  const handleOpenVuln = useCallback((id: string) => openVulnerability(id, componentRef), [openVulnerability, componentRef])

  if (!component) return null

  const licenses = componentLicenseLabels(component)
  const registryUrl = safeHttpUrl(componentRegistryUrl(component))
  const homepage = safeHttpUrl(component.homepage)

  return (
    <Drawer open onClose={onClose} ariaLabel={t('details.title')} testId="component-drawer">
      <div className="drawer__body">
        <div className="detail-hero">
          <span className="detail-hero__icon">
            <IconSlot size={40}>
              <PackageIcon name={component.name} ecosystem={component.type} size={34} />
            </IconSlot>
          </span>
          <div className="detail-hero__main">
            <p className="detail-hero__eyebrow">{t('details.title')}</p>
            <h2 className="detail-hero__name">{component.name}</h2>
            <div className="detail-hero__meta">
              {component.version.length > 0 ? (
                <span className="detail-hero__version mono">{component.version}</span>
              ) : (
                <span className="badge badge--unresolved">{t('components.badge.unresolved')}</span>
              )}
              <span className="tag">{component.type}</span>
              {component.dev ? <span className="badge">{t('components.badge.dev')}</span> : null}
              {component.optional ? <span className="badge">{t('components.badge.optional')}</span> : null}
              {component.installed ? <span className="badge">{t('components.badge.installed')}</span> : null}
            </div>
          </div>
        </div>

        <Section title={t('details.purl')}>
          <div className="copy-row">
            <code className="code mono" title={component.purl}>
              {component.purl}
            </code>
            <CopyButton value={component.purl} label={t('a11y.copyPurl')} />
          </div>
        </Section>

        <Section title={t('details.registry')}>
          <div className="link-row">
            {registryUrl ? (
              <a className="ext-link" href={registryUrl} target="_blank" rel="noopener noreferrer">
                <LinkIcon size={14} />
                <span className="ext-link__label">{t('details.registry')}</span>
                <ExternalLinkIcon size={12} />
                <span className="visually-hidden"> {t('a11y.opensInNewTab')}</span>
              </a>
            ) : (
              <span className="muted-dash">—</span>
            )}
            {homepage ? (
              <a className="ext-link" href={homepage} target="_blank" rel="noopener noreferrer">
                <span className="ext-link__label">{t('details.homepage')}</span>
                <ExternalLinkIcon size={12} />
                <span className="visually-hidden"> {t('a11y.opensInNewTab')}</span>
              </a>
            ) : null}
          </div>
        </Section>

        <Section title={t('details.licenses')}>
          {licenses.length > 0 ? (
            <div className="chip-row">
              {licenses.map((license) => (
                <span key={license} className="tag">
                  {license}
                </span>
              ))}
            </div>
          ) : (
            <span className="muted-dash">—</span>
          )}
        </Section>

        <Section title={t('details.scope')}>
          <div className="kv-grid">
            <Kv label={t('details.scope')}>
              <span className="tag tag--scope">{t(`scope.${component.scope}`)}</span>
            </Kv>
            <Kv label={t('details.dependencyType')}>
              {component.direct ? t('components.direct') : t('components.transitive')}
            </Kv>
          </div>
        </Section>

        {component.integrity || (component.hashes && component.hashes.length > 0) ? (
          <Section title={t('details.hashes')}>
            <div className="hash-list">
              {component.hashes?.map((hash) => (
                <div key={`${hash.alg}:${hash.content}`} className="copy-row copy-row--tight">
                  <span className="tag tag--mono">{hash.alg}</span>
                  <code className="code code--truncate mono" title={hash.content}>
                    {truncateMiddle(hash.content, 64)}
                  </code>
                  <CopyButton value={hash.content} label={t('a11y.copyValue')} />
                </div>
              ))}
              {component.integrity ? (
                <div className="copy-row copy-row--tight">
                  <span className="tag tag--mono">{t('details.integrity')}</span>
                  <code className="code code--truncate mono" title={component.integrity}>
                    {truncateMiddle(component.integrity, 64)}
                  </code>
                  <CopyButton value={component.integrity} label={t('a11y.copyValue')} />
                </div>
              ) : null}
            </div>
          </Section>
        ) : null}

        <Section title={t('details.manifest')}>
          <div className="kv-grid">
            <Kv label={t('details.manifest')}>
              <code className="code mono">{component.source.manifest}</code>
            </Kv>
            {component.source.raw ? (
              <Kv label={t('details.declared')}>
                <code className="code mono">{component.source.raw}</code>
              </Kv>
            ) : null}
            <Kv label={t('details.resolvedBy')}>{t(`details.resolvedBy.${resolvedByKey(component.source.resolvedBy)}`)}</Kv>
          </div>
        </Section>

        <div className="detail-columns">
          <Section title={t('details.dependencies')} count={dependencies.length}>
            {dependencies.length > 0 ? (
              <div className="detail-list">
                {dependencies.map((dependency) => (
                  <button
                    key={dependency.ref}
                    type="button"
                    className="detail-list__item"
                    onClick={() => handleOpenComponent(dependency.ref)}
                  >
                    <span className="detail-list__name">{dependency.name}</span>
                    <span className="detail-list__version mono">{dependency.version}</span>
                  </button>
                ))}
              </div>
            ) : (
              <p className="detail-empty">{t('common.none')}</p>
            )}
          </Section>
          <Section title={t('details.dependents')} count={dependents.length}>
            {dependents.length > 0 ? (
              <div className="detail-list">
                {dependents.map((dependent) => (
                  <button
                    key={dependent.ref}
                    type="button"
                    className="detail-list__item"
                    onClick={() => handleOpenComponent(dependent.ref)}
                  >
                    <span className="detail-list__name">{dependent.name}</span>
                    <span className="detail-list__version mono">{dependent.version}</span>
                  </button>
                ))}
              </div>
            ) : (
              <p className="detail-empty">{t('common.none')}</p>
            )}
          </Section>
        </div>

        <Section title={t('details.vulnerabilities')} count={matches.length}>
          {matches.length > 0 ? (
            <div className="drawer-vulns">
              {matches.map((match) => (
                <button
                  key={match.vuln.id}
                  type="button"
                  className="drawer-vuln"
                  onClick={() => handleOpenVuln(match.vuln.id)}
                >
                  <SeverityPill severity={match.severity} />
                  <span className="drawer-vuln__body">
                    <span className="drawer-vuln__id mono">{match.vuln.id}</span>
                    <span className="drawer-vuln__summary">{match.vuln.summary ?? ''}</span>
                  </span>
                  <ChevronRightIcon size={13} className="drawer-vuln__chevron" />
                </button>
              ))}
            </div>
          ) : (
            <div className="detail-clean">
              <ShieldIcon size={15} />
              <span>{t('details.noVulnerabilities')}</span>
            </div>
          )}
        </Section>
      </div>
    </Drawer>
  )
}

function resolvedByKey(resolvedBy: string): string {
  switch (resolvedBy) {
    case 'lockfile':
      return 'lockfile'
    case 'manifest':
      return 'manifest'
    case 'installed-tree':
      return 'installedTree'
    case 'import':
      return 'import'
    default:
      return 'manifest'
  }
}
