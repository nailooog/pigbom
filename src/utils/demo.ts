/**
 * Synthetic, in-memory BOM used only in development (`?demo=1`) to design and
 * verify the workspace before the scanning engine is wired. Never shipped in a
 * production build: it is dynamically imported behind an `import.meta.env.DEV`
 * guard.
 */
import type {
  BomComponent,
  BomDocument,
  BomEdge,
  BomHash,
  BomProject,
  Ecosystem,
  ManifestInfo,
  PackageScope,
  Severity,
  VulnDbMeta,
  VulnMatch,
  VulnRecord,
  VulnSourceId,
} from '@/types'

interface Spec {
  key: string
  type: Ecosystem
  name: string
  version: string
  namespace?: string
  scope?: PackageScope
  dev?: boolean
  optional?: boolean
  direct?: boolean
  deps?: string[]
  licenses: string[]
  manifest: string
  description?: string
  integrity?: string
  installed?: boolean
}

const NPM_MANIFEST = 'package-lock.json'
const PY_MANIFEST = 'services/api/requirements.txt'
const GO_MANIFEST = 'services/gateway/go.sum'
const CARGO_MANIFEST = 'services/worker/Cargo.lock'
const MAVEN_MANIFEST = 'services/billing/pom.xml'
const GEM_MANIFEST = 'services/legacy/Gemfile.lock'
const COMPOSER_MANIFEST = 'services/cms/composer.lock'
const NUGET_MANIFEST = 'services/reports/packages.lock.json'

const SPECS: readonly Spec[] = [
  // ── npm ────────────────────────────────────────────────────────────────────
  { key: 'express', type: 'npm', name: 'express', version: '4.17.1', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['body-parser', 'cookie', 'debug', 'qs', 'send'], description: 'Fast, unopinionated, minimalist web framework.' },
  { key: 'body-parser', type: 'npm', name: 'body-parser', version: '1.19.2', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['bytes', 'http-errors', 'qs', 'raw-body'] },
  { key: 'bytes', type: 'npm', name: 'bytes', version: '3.1.2', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'http-errors', type: 'npm', name: 'http-errors', version: '1.8.1', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['depd', 'statuses'] },
  { key: 'depd', type: 'npm', name: 'depd', version: '1.1.2', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'statuses', type: 'npm', name: 'statuses', version: '1.5.0', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'raw-body', type: 'npm', name: 'raw-body', version: '2.4.3', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['bytes', 'http-errors'] },
  { key: 'cookie', type: 'npm', name: 'cookie', version: '0.4.2', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'debug', type: 'npm', name: 'debug', version: '2.6.8', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['ms'] },
  { key: 'ms', type: 'npm', name: 'ms', version: '2.0.0', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'qs', type: 'npm', name: 'qs', version: '6.9.7', licenses: ['BSD-3-Clause'], manifest: NPM_MANIFEST },
  { key: 'send', type: 'npm', name: 'send', version: '0.17.2', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['debug', 'http-errors', 'mime'] },
  { key: 'mime', type: 'npm', name: 'mime', version: '1.6.0', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'lodash', type: 'npm', name: 'lodash', version: '4.17.20', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST, description: 'Lodash modular utilities.' },
  { key: 'lodash-es', type: 'npm', name: 'lodash-es', version: '4.17.20', licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['lodash'] },
  { key: 'axios', type: 'npm', name: 'axios', version: '0.21.1', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['follow-redirects'] },
  { key: 'follow-redirects', type: 'npm', name: 'follow-redirects', version: '1.14.7', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'ejs', type: 'npm', name: 'ejs', version: '3.1.6', direct: true, licenses: ['Apache-2.0'], manifest: NPM_MANIFEST, deps: ['jake'] },
  { key: 'jake', type: 'npm', name: 'jake', version: '10.8.5', licenses: ['Apache-2.0'], manifest: NPM_MANIFEST, deps: ['async', 'chalk', 'minimist'] },
  { key: 'async', type: 'npm', name: 'async', version: '3.2.3', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'chalk', type: 'npm', name: 'chalk', version: '4.1.2', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'minimist', type: 'npm', name: 'minimist', version: '1.2.5', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'jsonwebtoken', type: 'npm', name: 'jsonwebtoken', version: '8.5.1', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST, deps: ['ms', 'semver'] },
  { key: 'semver', type: 'npm', name: 'semver', version: '5.7.1', licenses: ['ISC'], manifest: NPM_MANIFEST },
  { key: 'ws', type: 'npm', name: 'ws', version: '7.4.6', direct: true, optional: true, scope: 'optional', licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'moment', type: 'npm', name: 'moment', version: '2.29.1', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'types-express', type: 'npm', name: 'express', namespace: '@types', version: '4.17.13', dev: true, scope: 'dev', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'types-node', type: 'npm', name: 'node', namespace: '@types', version: '17.0.21', dev: true, scope: 'dev', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'typescript', type: 'npm', name: 'typescript', version: '4.6.2', dev: true, scope: 'dev', direct: true, licenses: ['Apache-2.0'], manifest: NPM_MANIFEST },
  { key: 'jest', type: 'npm', name: 'jest', version: '27.5.1', dev: true, scope: 'dev', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'eslint', type: 'npm', name: 'eslint', version: '8.11.0', dev: true, scope: 'dev', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },
  { key: 'prettier', type: 'npm', name: 'prettier', version: '2.6.0', dev: true, scope: 'dev', direct: true, licenses: ['MIT'], manifest: NPM_MANIFEST },

  // ── PyPI ──────────────────────────────────────────────────────────────────
  { key: 'django', type: 'pypi', name: 'Django', version: '3.2.12', direct: true, licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST, deps: ['sqlparse', 'asgiref', 'pytz'], description: 'A high-level Python web framework.' },
  { key: 'sqlparse', type: 'pypi', name: 'sqlparse', version: '0.4.2', licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST },
  { key: 'asgiref', type: 'pypi', name: 'asgiref', version: '3.4.1', licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST },
  { key: 'pytz', type: 'pypi', name: 'pytz', version: '2021.3', licenses: ['MIT'], manifest: PY_MANIFEST },
  { key: 'drf', type: 'pypi', name: 'djangorestframework', version: '3.13.1', direct: true, licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST, deps: ['django'] },
  { key: 'requests', type: 'pypi', name: 'requests', version: '2.27.1', direct: true, licenses: ['Apache-2.0'], manifest: PY_MANIFEST, deps: ['urllib3', 'certifi', 'idna', 'charset-normalizer'] },
  { key: 'urllib3', type: 'pypi', name: 'urllib3', version: '1.26.8', licenses: ['MIT'], manifest: PY_MANIFEST },
  { key: 'certifi', type: 'pypi', name: 'certifi', version: '2021.10.8', licenses: ['MPL-2.0'], manifest: PY_MANIFEST },
  { key: 'idna', type: 'pypi', name: 'idna', version: '3.3', licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST },
  { key: 'charset-normalizer', type: 'pypi', name: 'charset-normalizer', version: '2.0.12', licenses: ['MIT'], manifest: PY_MANIFEST },
  { key: 'pyyaml', type: 'pypi', name: 'PyYAML', version: '6.0', direct: true, licenses: ['MIT'], manifest: PY_MANIFEST },
  { key: 'pillow', type: 'pypi', name: 'Pillow', version: '9.0.1', direct: true, licenses: ['HPND'], manifest: PY_MANIFEST },
  { key: 'jinja2', type: 'pypi', name: 'Jinja2', version: '3.0.3', direct: true, licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST, deps: ['markupsafe'] },
  { key: 'markupsafe', type: 'pypi', name: 'MarkupSafe', version: '2.1.0', licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST },
  { key: 'cryptography', type: 'pypi', name: 'cryptography', version: '36.0.1', direct: true, licenses: ['Apache-2.0', 'BSD-3-Clause'], manifest: PY_MANIFEST, deps: ['cffi'] },
  { key: 'cffi', type: 'pypi', name: 'cffi', version: '1.15.0', licenses: ['MIT'], manifest: PY_MANIFEST, deps: ['pycparser'] },
  { key: 'pycparser', type: 'pypi', name: 'pycparser', version: '2.21', licenses: ['BSD-3-Clause'], manifest: PY_MANIFEST },

  // ── Go ────────────────────────────────────────────────────────────────────
  { key: 'gin', type: 'golang', name: 'gin', namespace: 'github.com/gin-gonic', version: '1.7.7', direct: true, licenses: ['MIT'], manifest: GO_MANIFEST, deps: ['xnet'] },
  { key: 'mux', type: 'golang', name: 'mux', namespace: 'github.com/gorilla', version: '1.8.0', direct: true, licenses: ['BSD-3-Clause'], manifest: GO_MANIFEST },
  { key: 'xnet', type: 'golang', name: 'net', namespace: 'golang.org/x', version: '0.0.0-20220225172249-27dd8689420f', licenses: ['BSD-3-Clause'], manifest: GO_MANIFEST, deps: ['xtext', 'xsys'] },
  { key: 'xtext', type: 'golang', name: 'text', namespace: 'golang.org/x', version: '0.3.7', licenses: ['BSD-3-Clause'], manifest: GO_MANIFEST },
  { key: 'xsys', type: 'golang', name: 'sys', namespace: 'golang.org/x', version: '0.0.0-20220315194320-039c03cc5b86', licenses: ['BSD-3-Clause'], manifest: GO_MANIFEST },
  { key: 'xcrypto', type: 'golang', name: 'crypto', namespace: 'golang.org/x', version: '0.0.0-20220314234659-1baeb1ce4c0b', licenses: ['BSD-3-Clause'], manifest: GO_MANIFEST },

  // ── Cargo ─────────────────────────────────────────────────────────────────
  { key: 'hyper', type: 'cargo', name: 'hyper', version: '0.14.17', direct: true, licenses: ['MIT'], manifest: CARGO_MANIFEST, deps: ['tokio', 'serde', 'httparse'] },
  { key: 'tokio', type: 'cargo', name: 'tokio', version: '1.17.0', licenses: ['MIT'], manifest: CARGO_MANIFEST, deps: ['bytes'] },
  { key: 'serde', type: 'cargo', name: 'serde', version: '1.0.136', licenses: ['MIT', 'Apache-2.0'], manifest: CARGO_MANIFEST },
  { key: 'bytes-rs', type: 'cargo', name: 'bytes', version: '1.1.0', licenses: ['MIT'], manifest: CARGO_MANIFEST },
  { key: 'httparse', type: 'cargo', name: 'httparse', version: '1.7.1', licenses: ['MIT', 'Apache-2.0'], manifest: CARGO_MANIFEST },
  { key: 'time', type: 'cargo', name: 'time', version: '0.3.7', direct: true, licenses: ['MIT', 'Apache-2.0'], manifest: CARGO_MANIFEST },

  // ── Maven ─────────────────────────────────────────────────────────────────
  { key: 'log4j', type: 'maven', name: 'log4j-core', namespace: 'org.apache.logging.log4j', version: '2.14.1', direct: true, licenses: ['Apache-2.0'], manifest: MAVEN_MANIFEST },
  { key: 'jackson', type: 'maven', name: 'jackson-databind', namespace: 'com.fasterxml.jackson.core', version: '2.12.3', direct: true, licenses: ['Apache-2.0'], manifest: MAVEN_MANIFEST },
  { key: 'commons-text', type: 'maven', name: 'commons-text', namespace: 'org.apache.commons', version: '1.9', direct: true, licenses: ['Apache-2.0'], manifest: MAVEN_MANIFEST },
  { key: 'spring-core', type: 'maven', name: 'spring-core', namespace: 'org.springframework', version: '5.3.15', direct: true, licenses: ['Apache-2.0'], manifest: MAVEN_MANIFEST, deps: ['spring-beans'] },
  { key: 'spring-beans', type: 'maven', name: 'spring-beans', namespace: 'org.springframework', version: '5.3.15', licenses: ['Apache-2.0'], manifest: MAVEN_MANIFEST },
  { key: 'logback', type: 'maven', name: 'logback-classic', namespace: 'ch.qos.logback', version: '1.2.10', direct: true, licenses: ['EPL-1.0'], manifest: MAVEN_MANIFEST, deps: ['slf4j'] },
  { key: 'slf4j', type: 'maven', name: 'slf4j-api', namespace: 'org.slf4j', version: '1.7.36', licenses: ['MIT'], manifest: MAVEN_MANIFEST },

  // ── RubyGems ──────────────────────────────────────────────────────────────
  { key: 'rails', type: 'gem', name: 'rails', version: '6.1.4.6', direct: true, licenses: ['MIT'], manifest: GEM_MANIFEST, deps: ['actionpack', 'activesupport'] },
  { key: 'actionpack', type: 'gem', name: 'actionpack', version: '6.1.4.6', licenses: ['MIT'], manifest: GEM_MANIFEST, deps: ['rack', 'nokogiri'] },
  { key: 'activesupport', type: 'gem', name: 'activesupport', version: '6.1.4.6', licenses: ['MIT'], manifest: GEM_MANIFEST },
  { key: 'rack', type: 'gem', name: 'rack', version: '2.2.3', licenses: ['MIT'], manifest: GEM_MANIFEST, deps: ['rack-test'] },
  { key: 'rack-test', type: 'gem', name: 'rack-test', version: '1.1.0', licenses: ['MIT'], manifest: GEM_MANIFEST },
  { key: 'nokogiri', type: 'gem', name: 'nokogiri', version: '1.13.1', licenses: ['MIT'], manifest: GEM_MANIFEST, deps: ['racc'] },
  { key: 'racc', type: 'gem', name: 'racc', version: '1.6.0', licenses: ['MIT'], manifest: GEM_MANIFEST },
  { key: 'puma', type: 'gem', name: 'puma', version: '5.6.2', direct: true, licenses: ['BSD-3-Clause'], manifest: GEM_MANIFEST },

  // ── Composer ──────────────────────────────────────────────────────────────
  { key: 'guzzle', type: 'composer', name: 'guzzle', namespace: 'guzzlehttp', version: '7.4.1', direct: true, licenses: ['MIT'], manifest: COMPOSER_MANIFEST, deps: ['psr-http-client', 'symfony-polyfill'] },
  { key: 'psr-http-client', type: 'composer', name: 'http-client', namespace: 'psr', version: '1.0.1', licenses: ['MIT'], manifest: COMPOSER_MANIFEST },
  { key: 'symfony-polyfill', type: 'composer', name: 'polyfill-mbstring', namespace: 'symfony', version: '1.25.0', licenses: ['MIT'], manifest: COMPOSER_MANIFEST },

  // ── NuGet ─────────────────────────────────────────────────────────────────
  { key: 'newtonsoft', type: 'nuget', name: 'Newtonsoft.Json', version: '12.0.3', direct: true, licenses: ['MIT'], manifest: NUGET_MANIFEST },
  { key: 'ms-logging', type: 'nuget', name: 'Microsoft.Extensions.Logging', version: '6.0.0', direct: true, licenses: ['MIT'], manifest: NUGET_MANIFEST, deps: ['ms-di'] },
  { key: 'ms-di', type: 'nuget', name: 'Microsoft.Extensions.DependencyInjection', version: '6.0.0', licenses: ['MIT'], manifest: NUGET_MANIFEST, deps: ['ms-abstractions'] },
  { key: 'ms-abstractions', type: 'nuget', name: 'Microsoft.Extensions.DependencyInjection.Abstractions', version: '6.0.0', licenses: ['MIT'], manifest: NUGET_MANIFEST },
]

interface VulnDef {
  id: string
  aliases: string[]
  keys: string[]
  fixed?: string
  summary: string
  details: string
  severity: Severity
  score?: number
  vector?: string
  cwes?: string[]
  published: string
  modified?: string
  sources: VulnSourceId[]
  references: { type: string; url: string }[]
}

const VULNS: readonly VulnDef[] = [
  {
    id: 'CVE-2021-23337',
    aliases: ['GHSA-35jh-r3h4-6jhm'],
    keys: ['lodash', 'lodash-es'],
    fixed: '4.17.21',
    summary: 'Command injection in lodash.template',
    details:
      'lodash versions prior to 4.17.21 are vulnerable to command injection via the template function. The implication of this vulnerability is that an attacker with control over the template string can execute arbitrary code on the host.',
    severity: 'high',
    score: 7.2,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-94', 'CWE-77'],
    published: '2021-02-15T13:15:00Z',
    modified: '2023-11-08T04:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [
      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' },
      { type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' },
      { type: 'FIX', url: 'https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c' },
    ],
  },
  {
    id: 'CVE-2022-24999',
    aliases: ['GHSA-hrpp-h998-j3pp'],
    keys: ['qs', 'express'],
    fixed: '4.17.3',
    summary: 'Prototype pollution in qs allows denial of service',
    details:
      'qs before 6.10.3, as used in Express before 4.17.3 and other products, allows attackers to cause a denial of service because an array of 10,000 elements is not properly limited.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-1321'],
    published: '2022-11-22T20:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [
      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-hrpp-h998-j3pp' },
      { type: 'REPORT', url: 'https://github.com/expressjs/express/issues/4938' },
    ],
  },
  {
    id: 'CVE-2021-3749',
    aliases: ['GHSA-cph5-m8f7-6c5x'],
    keys: ['axios'],
    fixed: '0.21.2',
    summary: 'Regular expression denial of service in axios',
    details:
      'axios before 0.21.2 is vulnerable to regular expression denial of service when a crafted request URL is processed by the URL parser. An attacker can cause the process to hang.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-1333'],
    published: '2021-08-31T19:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-cph5-m8f7-6c5x' }],
  },
  {
    id: 'CVE-2022-29078',
    aliases: ['GHSA-phwq-j96m-2c2q'],
    keys: ['ejs'],
    fixed: '3.1.7',
    summary: 'Server-side template injection in ejs',
    details:
      'The ejs template engine is vulnerable to server-side template injection when the outputFunctionName option is set from untrusted input, allowing remote code execution.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-94'],
    published: '2022-04-25T14:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [
      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-phwq-j96m-2c2q' },
      { type: 'FIX', url: 'https://github.com/mde/ejs/commit/15ee698b74b372a2ce73ffb4f3911b08b6b0de1c' },
    ],
  },
  {
    id: 'CVE-2022-23529',
    aliases: ['GHSA-27h2-hvpr-p74q'],
    keys: ['jsonwebtoken'],
    fixed: '9.0.0',
    summary: 'Remote code execution in jsonwebtoken',
    details:
      'jsonwebtoken before 9.0.0 allows a malicious actor to remotely execute code via the secretOrPublicKey parameter when the verify function is used with a crafted key.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-502'],
    published: '2022-12-22T15:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-27h2-hvpr-p74q' }],
  },
  {
    id: 'CVE-2021-44906',
    aliases: ['GHSA-xvch-5gv4-984h'],
    keys: ['minimist'],
    fixed: '1.2.6',
    summary: 'Prototype pollution in minimist',
    details:
      'minimist before 1.2.6 is vulnerable to prototype pollution via the constructor and __proto__ keys, allowing an attacker to alter object prototypes.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-1321'],
    published: '2022-03-17T16:15:00Z',
    sources: ['osv', 'ghsa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h' }],
  },
  {
    id: 'CVE-2022-31129',
    aliases: ['GHSA-wc69-rhjr-hc9g'],
    keys: ['moment'],
    fixed: '2.29.4',
    summary: 'Regular expression denial of service in moment',
    details:
      'moment before 2.29.4 is vulnerable to regular expression denial of service when parsing a crafted date string with a high number of digits.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-1333'],
    published: '2022-07-07T22:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-wc69-rhjr-hc9g' }],
  },
  {
    id: 'CVE-2021-32640',
    aliases: ['GHSA-6fc8-4gx4-v693'],
    keys: ['ws'],
    fixed: '7.4.7',
    summary: 'Regular expression denial of service in ws',
    details:
      'ws before 7.4.7 is vulnerable to a regular expression denial of service when handling a crafted Sec-WebSocket-Protocol header.',
    severity: 'medium',
    score: 5.3,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    cwes: ['CWE-1333'],
    published: '2021-06-10T16:15:00Z',
    sources: ['osv', 'ghsa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-6fc8-4gx4-v693' }],
  },
  {
    id: 'CVE-2022-28346',
    aliases: ['GHSA-8c5j-9r9f-c6w8'],
    keys: ['django'],
    fixed: '3.2.13',
    summary: 'SQL injection in Django QuerySet.annotate',
    details:
      'Django 2.2 before 2.2.28, 3.2 before 3.2.13 and 4.0 before 4.0.4 allow SQL injection via QuerySet.annotate, alias, aggregate and extra with crafted column aliases.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-89'],
    published: '2022-04-11T20:15:00Z',
    sources: ['osv', 'pypa', 'nvd'],
    references: [
      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-8c5j-9r9f-c6w8' },
      { type: 'WEB', url: 'https://www.djangoproject.com/weblog/2022/apr/11/security-releases/' },
    ],
  },
  {
    id: 'CVE-2023-32681',
    aliases: ['GHSA-j8r2-6x86-q33q'],
    keys: ['requests'],
    fixed: '2.31.0',
    summary: 'Proxy-Authorization header leak in requests',
    details:
      'requests before 2.31.0 can leak Proxy-Authorization headers to destination servers when following HTTPS redirects in certain proxy configurations.',
    severity: 'high',
    score: 6.1,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N',
    cwes: ['CWE-200'],
    published: '2023-05-25T18:15:00Z',
    sources: ['osv', 'pypa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-j8r2-6x86-q33q' }],
  },
  {
    id: 'CVE-2023-45803',
    aliases: ['GHSA-g4mx-q9vg-27p4'],
    keys: ['urllib3'],
    fixed: '1.26.18',
    summary: 'Request body not stripped after redirect in urllib3',
    details:
      'urllib3 before 1.26.18 does not remove the request body when a redirect changes the method from POST to GET, potentially leaking sensitive data.',
    severity: 'medium',
    score: 4.2,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:H/I:N/A:N',
    cwes: ['CWE-200'],
    published: '2023-10-17T16:15:00Z',
    sources: ['osv', 'pypa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-g4mx-q9vg-27p4' }],
  },
  {
    id: 'CVE-2024-22195',
    aliases: ['GHSA-h5c8-rqwp-cp95'],
    keys: ['jinja2'],
    fixed: '3.1.3',
    summary: 'Cross-site scripting in Jinja2 xmlattr filter',
    details:
      'Jinja2 before 3.1.3 does not correctly validate keys passed to the xmlattr filter, allowing an attacker to inject arbitrary attributes and script content.',
    severity: 'medium',
    score: 5.4,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
    cwes: ['CWE-79'],
    published: '2024-01-11T17:15:00Z',
    sources: ['osv', 'pypa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-h5c8-rqwp-cp95' }],
  },
  {
    id: 'CVE-2023-49083',
    aliases: ['GHSA-jfhm-5ghh-2f97'],
    keys: ['cryptography'],
    fixed: '41.0.6',
    summary: 'Null pointer dereference in cryptography certificate parsing',
    details:
      'cryptography before 41.0.6 can segfault when loading a crafted PKCS7 certificate bundle, causing a denial of service.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-476'],
    published: '2023-11-29T15:15:00Z',
    sources: ['osv', 'pypa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-jfhm-5ghh-2f97' }],
  },
  {
    id: 'CVE-2021-44228',
    aliases: ['GHSA-jfh8-c2jp-5v3q'],
    keys: ['log4j'],
    fixed: '2.15.0',
    summary: 'Remote code execution in Log4j 2',
    details:
      'Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases) allow JNDI features used in configuration, log messages and parameters to be exploited for remote code execution.',
    severity: 'critical',
    score: 10,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    cwes: ['CWE-502', 'CWE-917'],
    published: '2021-12-10T10:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [
      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-jfh8-c2jp-5v3q' },
      { type: 'WEB', url: 'https://logging.apache.org/log4j/2.x/security.html' },
    ],
  },
  {
    id: 'CVE-2022-42003',
    aliases: ['GHSA-57j2-w4cx-62h2'],
    keys: ['jackson'],
    fixed: '2.13.4.1',
    summary: 'Uncontrolled resource consumption in jackson-databind',
    details:
      'jackson-databind before 2.13.4.1 allows a denial of service when deserializing a deeply nested array with the UNWRAP_SINGLE_VALUE_ARRAYS feature enabled.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-400'],
    published: '2022-10-02T15:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-57j2-w4cx-62h2' }],
  },
  {
    id: 'CVE-2022-42889',
    aliases: ['GHSA-599f-7c49-w659'],
    keys: ['commons-text'],
    fixed: '1.10.0',
    summary: 'Remote code execution in Apache Commons Text',
    details:
      'Apache Commons Text before 1.10.0 performs variable interpolation without adequate input validation, allowing remote code execution through the StringSubstitutor API.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-94'],
    published: '2022-10-13T15:15:00Z',
    sources: ['osv', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-599f-7c49-w659' }],
  },
  {
    id: 'CVE-2022-22965',
    aliases: ['GHSA-36p3-wjmg-h94x'],
    keys: ['spring-core'],
    fixed: '5.3.18',
    summary: 'Remote code execution in Spring Framework',
    details:
      'Spring Framework before 5.3.18 and 5.2.20 allows remote code execution via data binding to class loader properties on JDK 9 and above when running on Tomcat.',
    severity: 'critical',
    score: 9.8,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwes: ['CWE-94'],
    published: '2022-04-01T02:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-36p3-wjmg-h94x' }],
  },
  {
    id: 'CVE-2022-30122',
    aliases: ['GHSA-hrqr-hxpp-chr3'],
    keys: ['rack'],
    fixed: '2.2.4',
    summary: 'Denial of service in Rack multipart parsing',
    details:
      'Rack before 2.2.4 allows a denial of service through a crafted multipart request that consumes excessive memory while parsing nested boundaries.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-400'],
    published: '2022-06-09T17:15:00Z',
    sources: ['osv', 'rubysec', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-hrqr-hxpp-chr3' }],
  },
  {
    id: 'CVE-2022-24836',
    aliases: ['GHSA-cgx6-hpwq-fhv5'],
    keys: ['nokogiri'],
    fixed: '1.13.4',
    summary: 'Regular expression denial of service in Nokogiri',
    details:
      'Nokogiri before 1.13.4 is vulnerable to an inefficient regular expression when parsing XML, allowing a crafted document to cause a denial of service.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-1333'],
    published: '2022-04-12T16:15:00Z',
    sources: ['osv', 'rubysec'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-cgx6-hpwq-fhv5' }],
  },
  {
    id: 'CVE-2022-31042',
    aliases: ['GHSA-25mq-v9x4-gg4x'],
    keys: ['guzzle'],
    fixed: '7.4.4',
    summary: 'Cookie leakage in Guzzle',
    details:
      'Guzzle before 7.4.4 allows cookies for a domain to be set on requests to a different domain during a redirect, leaking credentials.',
    severity: 'medium',
    score: 5.3,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    cwes: ['CWE-200'],
    published: '2022-06-10T15:15:00Z',
    sources: ['osv', 'php', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-25mq-v9x4-gg4x' }],
  },
  {
    id: 'CVE-2024-21907',
    aliases: ['GHSA-5crp-9r3c-p9vr'],
    keys: ['newtonsoft'],
    fixed: '13.0.1',
    summary: 'Denial of service in Newtonsoft.Json',
    details:
      'Newtonsoft.Json before 13.0.1 can throw an unhandled exception while parsing deeply nested JSON, causing a denial of service.',
    severity: 'high',
    score: 7.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-755'],
    published: '2024-01-03T01:15:00Z',
    sources: ['osv', 'ghsa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-5crp-9r3c-p9vr' }],
  },
  {
    id: 'GO-2022-0969',
    aliases: ['CVE-2022-27664'],
    keys: ['xnet'],
    fixed: '0.0.0-20220906165146-f3363e06e74c',
    summary: 'HTTP/2 server can be panicked by malformed requests',
    details:
      'A malformed HTTP/2 request with a very large header can cause a panic in golang.org/x/net/http2, leading to a denial of service.',
    severity: 'medium',
    score: 5.9,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cwes: ['CWE-400'],
    published: '2022-09-06T00:00:00Z',
    sources: ['govulndb', 'osv'],
    references: [{ type: 'ADVISORY', url: 'https://pkg.go.dev/vuln/GO-2022-0969' }],
  },
  {
    id: 'RUSTSEC-2020-0071',
    aliases: ['CVE-2020-26235'],
    keys: ['time'],
    fixed: '0.3.8',
    summary: 'Potential segfault in the time crate',
    details:
      'The time crate before 0.3.8 can invoke undefined behavior when local time is used in a multi-threaded program because the underlying C library call is not thread safe.',
    severity: 'medium',
    score: 4.7,
    vector: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
    cwes: ['CWE-676'],
    published: '2020-11-18T00:00:00Z',
    sources: ['rustsec', 'osv'],
    references: [{ type: 'ADVISORY', url: 'https://rustsec.org/advisories/RUSTSEC-2020-0071' }],
  },
  {
    id: 'CVE-2017-16137',
    aliases: ['GHSA-9c47-m6qq-7p4h'],
    keys: ['debug'],
    fixed: '2.6.9',
    summary: 'Regular expression denial of service in debug',
    details:
      'The debug module before 2.6.9 is vulnerable to regular expression denial of service through a crafted string, causing the process to become unresponsive.',
    severity: 'low',
    score: 3.7,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
    cwes: ['CWE-1333'],
    published: '2018-06-07T02:29:00Z',
    sources: ['osv', 'ghsa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-9c47-m6qq-7p4h' }],
  },
  {
    id: 'CVE-2022-25883',
    aliases: ['GHSA-c2qf-rxjj-qqgw'],
    keys: ['semver'],
    fixed: '5.7.2',
    summary: 'Regular expression denial of service in semver',
    details:
      'semver before 5.7.2, 6.3.1 and 7.5.2 is vulnerable to regular expression denial of service via a crafted version string with a large number of digits.',
    severity: 'high',
    score: 5.3,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    cwes: ['CWE-1333'],
    published: '2023-06-21T15:15:00Z',
    sources: ['osv', 'ghsa', 'nvd'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-c2qf-rxjj-qqgw' }],
  },
  {
    id: 'CVE-2024-28849',
    aliases: ['GHSA-cxjh-pqwp-8mfp'],
    keys: ['follow-redirects'],
    fixed: '1.15.6',
    summary: 'Credential leakage in follow-redirects',
    details:
      'follow-redirects before 1.15.6 forwards the Proxy-Authorization header to the destination host when following a redirect, leaking proxy credentials.',
    severity: 'medium',
    score: 6.5,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cwes: ['CWE-200'],
    published: '2024-03-15T09:15:00Z',
    sources: ['osv', 'ghsa'],
    references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-cxjh-pqwp-8mfp' }],
  },
]

function componentDisplayName(component: BomComponent): string {
  const { namespace, name } = component
  if (!namespace) return name
  if (component.type === 'maven') return `${namespace}:${name}`
  return `${namespace}/${name}`
}

function purlFor(spec: Spec): string {
  const namespace = spec.namespace ? `${spec.namespace}/` : ''
  return `pkg:${spec.type}/${namespace}${spec.name}@${spec.version}`
}

function hashesFor(spec: Spec): BomHash[] | undefined {
  if (spec.type !== 'npm') return undefined
  const seed = spec.name.length + spec.version.length
  return [
    {
      alg: 'sha512',
      content: `${'A'.repeat(seed % 40)}${spec.name.replace(/[^a-z0-9]/gi, '')}${'Z'.repeat(20)}`.slice(0, 88),
    },
  ]
}

export function createDemoDocument(): BomDocument {
  const components: BomComponent[] = []
  const byKey = new Map<string, BomComponent>()
  for (const spec of SPECS) {
    const direct = spec.direct === true
    const component: BomComponent = {
      ref: purlFor(spec),
      purl: purlFor(spec),
      type: spec.type,
      namespace: spec.namespace,
      name: spec.name,
      version: spec.version,
      scope: spec.scope ?? (spec.dev ? 'dev' : spec.optional ? 'optional' : 'required'),
      direct,
      dev: spec.dev === true,
      optional: spec.optional === true,
      licenses: spec.licenses.map((id) => ({ id })),
      hashes: hashesFor(spec),
      integrity:
        spec.type === 'npm'
          ? `sha512-${'K'.repeat(40)}${spec.name.length}${'Q'.repeat(20)}`
          : undefined,
      source: { manifest: spec.manifest, resolvedBy: 'lockfile' },
      registryUrl: undefined,
      description: spec.description,
      installed: spec.installed,
      dependencies: [],
    }
    components.push(component)
    byKey.set(spec.key, component)
  }

  const edges: BomEdge[] = []
  for (const spec of SPECS) {
    const component = byKey.get(spec.key)
    if (!component) continue
    for (const depKey of spec.deps ?? []) {
      const dependency = byKey.get(depKey)
      if (!dependency) continue
      edges.push({ from: component.ref, to: dependency.ref })
      component.dependencies?.push(dependency.ref)
    }
  }

  const manifestFormats: Partial<Record<Ecosystem, [string, string]>> = {
    npm: ['package-lock.json', 'package-lock.json'],
    pypi: [PY_MANIFEST, 'requirements.txt'],
    golang: [GO_MANIFEST, 'go.sum'],
    cargo: [CARGO_MANIFEST, 'Cargo.lock'],
    maven: [MAVEN_MANIFEST, 'pom.xml'],
    gem: [GEM_MANIFEST, 'Gemfile.lock'],
    composer: [COMPOSER_MANIFEST, 'composer.lock'],
    nuget: [NUGET_MANIFEST, 'packages.lock.json'],
  }
  const manifestPaths = new Set(components.map((component) => component.source.manifest))
  const manifests: ManifestInfo[] = []
  for (const path of manifestPaths) {
    const owner = components.find((component) => component.source.manifest === path)
    if (!owner) continue
    const format = manifestFormats[owner.type]?.[1] ?? 'manifest'
    const declared = components.filter((component) => component.source.manifest === path && component.direct).length
    manifests.push({
      path,
      ecosystem: owner.type,
      format,
      name: owner.type === 'npm' ? 'demo-monorepo' : undefined,
      declared,
      resolved: components.filter((component) => component.source.manifest === path).length,
    })
  }

  const ecosystems: Ecosystem[] = []
  const ecosystemCounts: Partial<Record<Ecosystem, number>> = {}
  let dev = 0
  let optional = 0
  for (const component of components) {
    if (!ecosystems.includes(component.type)) ecosystems.push(component.type)
    ecosystemCounts[component.type] = (ecosystemCounts[component.type] ?? 0) + 1
    if (component.dev) dev += 1
    if (component.optional) optional += 1
  }
  const directComponents = components.filter((component) => component.direct)
  const project: BomProject = {
    name: 'demo-monorepo',
    version: '2.4.0',
    ecosystems,
    roots: directComponents.map((component) => component.ref),
    monorepo: ['npm-workspaces'],
  }

  return {
    schemaVersion: 1,
    id: 'bom_demo_01j8zk4m',
    generatedAt: '2026-12-11T08:42:16.000Z',
    generator: { name: 'Pig BOM', version: '1.0.0' },
    project,
    components,
    edges,
    manifests,
    stats: {
      manifests: manifests.length,
      components: components.length,
      direct: directComponents.length,
      transitive: components.length - directComponents.length,
      dev,
      optional,
      unresolved: 0,
      ecosystems: ecosystemCounts,
      filesScanned: 148,
      bytesRead: 2_418_003,
      durationMs: 2840,
    },
    source: { kind: 'archive', name: 'demo-project.zip', fileCount: 19, totalSize: 14_719 },
    warnings: [],
  }
}

function affectedPackageName(component: BomComponent): string {
  return componentDisplayName(component)
}

export function createDemoVulnResult(): { matches: VulnMatch[]; meta: VulnDbMeta } {
  const components = createDemoDocument().components
  const byKey = new Map<string, BomComponent>()
  const specKeys = new Map<string, string>()
  for (const spec of SPECS) specKeys.set(spec.key, purlFor(spec))
  for (const component of components) byKey.set(component.ref, component)

  const matches: VulnMatch[] = []
  const records = new Map<string, VulnRecord>()
  for (const def of VULNS) {
    const affected: VulnRecord['affected'] = []
    for (const key of def.keys) {
      const ref = specKeys.get(key)
      const component = ref ? byKey.get(ref) : undefined
      if (!component) continue
      affected.push({
        package: {
          ecosystem: component.type,
          name: affectedPackageName(component),
          purl: component.purl,
        },
        ranges: def.fixed
          ? [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: def.fixed }] }]
          : undefined,
      })
    }
    const record: VulnRecord = {
      id: def.id,
      aliases: def.aliases,
      summary: def.summary,
      details: def.details,
      severity: def.severity,
      cvss: def.score !== undefined ? { score: def.score, vector: def.vector, version: '3.1' } : undefined,
      cwes: def.cwes,
      published: def.published,
      modified: def.modified,
      affected,
      references: def.references,
      sources: def.sources,
    }
    records.set(def.id, record)
    for (const key of def.keys) {
      const ref = specKeys.get(key)
      const component = ref ? byKey.get(ref) : undefined
      if (!component) continue
      matches.push({
        ref: component.ref,
        componentName: componentDisplayName(component),
        componentVersion: component.version,
        ecosystem: component.type,
        direct: component.direct,
        vuln: record,
        matchedVersion: component.version,
        fixedVersion: def.fixed,
        severity: def.severity,
      })
    }
  }

  const ecosystems: VulnDbMeta['ecosystems'] = {
    npm: { buckets: 8, records: 1224, packages: 1180 },
    pypi: { buckets: 6, records: 890, packages: 860 },
    maven: { buckets: 4, records: 640, packages: 610 },
    golang: { buckets: 3, records: 310, packages: 298 },
    cargo: { buckets: 3, records: 265, packages: 250 },
    gem: { buckets: 2, records: 230, packages: 220 },
    composer: { buckets: 2, records: 180, packages: 176 },
    nuget: { buckets: 2, records: 210, packages: 205 },
  }
  const meta: VulnDbMeta = {
    schema: 1,
    generatedAt: '2026-12-10T04:12:00.000Z',
    sources: [
      { id: 'osv', name: 'OSV', url: 'https://osv.dev', updatedAt: '2026-12-10T03:00:00.000Z', records: 3949, license: 'CC BY 4.0' },
      { id: 'ghsa', name: 'GitHub Advisory Database', url: 'https://github.com/advisories', updatedAt: '2026-12-10T02:40:00.000Z', records: 2450, license: 'CC BY 4.0' },
      { id: 'nvd', name: 'National Vulnerability Database', url: 'https://nvd.nist.gov', updatedAt: '2026-12-09T23:10:00.000Z', records: 1204, license: 'Public domain' },
      { id: 'pypa', name: 'PyPA Advisory Database', url: 'https://github.com/pypa/advisory-database', updatedAt: '2026-12-09T19:25:00.000Z', records: 890, license: 'CC0 1.0' },
      { id: 'govulndb', name: 'Go Vulnerability Database', url: 'https://vuln.go.dev', updatedAt: '2026-12-09T18:05:00.000Z', records: 310, license: 'CC BY 4.0' },
      { id: 'rustsec', name: 'RustSec Advisory Database', url: 'https://rustsec.org', updatedAt: '2026-12-09T12:30:00.000Z', records: 265, license: 'CC0 1.0' },
      { id: 'rubysec', name: 'RubySec Advisory Database', url: 'https://rubysec.com', updatedAt: '2026-12-08T21:00:00.000Z', records: 230, license: 'CC BY 4.0' },
    ],
    ecosystems,
    totalRecords: 3949,
  }

  return { matches, meta }
}
