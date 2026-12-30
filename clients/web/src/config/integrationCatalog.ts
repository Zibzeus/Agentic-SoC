// Integration catalog adopted from Vigil SOC (Apache-2.0) — 100% SIEM-agnostic.
// Full upstream attribution in NOTICE.md.

import cloudflareLogo from '../assets/vendors/cloudflare.svg'
import elasticLogo from '../assets/vendors/elastic.svg'
import githubLogo from '../assets/vendors/github.svg'
import googleLogo from '../assets/vendors/google.svg'
import googleSecopsLogo from '../assets/vendors/google-secops.svg'
import jiraLogo from '../assets/vendors/jira.svg'
import microsoftDefenderLogo from '../assets/vendors/microsoft-defender.svg'
import microsoftEntraIdLogo from '../assets/vendors/microsoft-entra-id.svg'
import microsoftTeamsLogo from '../assets/vendors/microsoft-teams.svg'
import oktaLogo from '../assets/vendors/okta.svg'
import opensearchLogo from '../assets/vendors/opensearch.svg'
import pagerdutyLogo from '../assets/vendors/pagerduty.svg'
import paloaltoLogo from '../assets/vendors/paloalto.svg'
import sentineloneLogo from '../assets/vendors/sentinelone.svg'
import slackLogo from '../assets/vendors/slack.svg'
import splunkLogo from '../assets/vendors/splunk.svg'
import virustotalLogo from '../assets/vendors/virustotal.svg'

export interface IntegrationField {
  name: string
  label: string
  type: 'text' | 'password' | 'url' | 'number' | 'boolean' | 'select'
  required?: boolean
  default?: string | number | boolean
  placeholder?: string
  helpText?: string
  options?: Array<{ value: string; label: string }>
  section?: string
}

export interface IntegrationMetadata {
  id: string
  name: string
  category: string
  transport: 'vendor_slice' | 'http' | 'stdio' | 'webhook'
  description: string
  logo?: string
  docs_url?: string
  proxy_supported?: boolean
  license?: string
  fields: IntegrationField[]
}

export const PROXY_FIELDS: IntegrationField[] = [
  {
    name: 'proxy_type',
    label: 'Proxy Type',
    type: 'select',
    section: 'proxy',
    default: 'none',
    options: [
      { value: 'none', label: 'None (direct connection)' },
      { value: 'http', label: 'HTTP proxy' },
      { value: 'socks5', label: 'SOCKS5 proxy' }
    ]
  },
  { name: 'proxy_host', label: 'Proxy Host', type: 'text', section: 'proxy', placeholder: 'proxy.internal' },
  { name: 'proxy_port', label: 'Proxy Port', type: 'number', section: 'proxy', placeholder: '3128' },
  { name: 'proxy_username', label: 'Proxy Username', type: 'text', section: 'proxy' },
  { name: 'proxy_password', label: 'Proxy Password', type: 'password', section: 'proxy' }
]

export const fieldsWithProxy = (meta: IntegrationMetadata): IntegrationField[] =>
  meta.proxy_supported ? [...meta.fields, ...PROXY_FIELDS] : meta.fields

export const INTEGRATION_CATALOG: IntegrationMetadata[] = [
  // --- SIEM / Data Lake ---
  {
    id: 'generic-siem',
    name: 'Generic SIEM / Webhook (OCSF · ECS · Wazuh · Splunk)',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    license: 'AGPL-3.0',
    description: 'SIEM-agnostic REST pull & HMAC-SHA256 webhook connector auto-normalizing OCSF, Elastic ECS, Wazuh, Splunk HEC, and Generic JSON.',
    proxy_supported: true,
    fields: [
      { name: 'base_url', label: 'SIEM Base URL', type: 'url', required: true, placeholder: 'https://siem.internal' },
      { name: 'api_token', label: 'API / Bearer Token', type: 'password', required: false, placeholder: 'tok_...' },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'splunk-mcp',
    name: 'Splunk (Official MCP)',
    category: 'SIEM / Data Lake',
    transport: 'http',
    logo: splunkLogo,
    license: 'Apache-2.0',
    description: 'Connect to the official Splunk MCP Server over HTTPS with bearer authentication.',
    docs_url: 'https://www.splunk.com',
    fields: [
      { name: 'url', label: 'Splunk MCP URL', type: 'url', required: true, placeholder: 'https://splunk-mcp.example.com/mcp' },
      { name: 'api_token', label: 'Bearer Token', type: 'password', required: true }
    ]
  },
  {
    id: 'splunk-selfhosted',
    name: 'Splunk (Self-Hosted REST)',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    logo: splunkLogo,
    license: 'Apache-2.0',
    description: 'Run SPL searches against self-hosted Splunk Enterprise management port (8089).',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'Management URL', type: 'url', required: true, placeholder: 'https://splunk.internal:8089' },
      { name: 'username', label: 'Username', type: 'text', required: true },
      { name: 'password', label: 'Password', type: 'password', required: true }
    ]
  },
  {
    id: 'elastic-siem',
    name: 'Elastic Security',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    logo: elasticLogo,
    license: 'Apache-2.0',
    description: 'Query Elasticsearch / Elastic Security indices for alerts, IOC hits, and detection rules.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'Elasticsearch URL', type: 'url', required: true, placeholder: 'https://elastic.internal:9200' },
      { name: 'api_key', label: 'API Key', type: 'password', required: true }
    ]
  },
  {
    id: 'opensearch',
    name: 'OpenSearch SIEM',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    logo: opensearchLogo,
    license: 'Apache-2.0',
    description: 'Search OpenSearch Security Analytics findings and raw telemetry indices.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'OpenSearch URL', type: 'url', required: true, placeholder: 'https://opensearch.internal:9200' },
      { name: 'username', label: 'Username', type: 'text', required: true },
      { name: 'password', label: 'Password', type: 'password', required: true }
    ]
  },
  {
    id: 'wazuh',
    name: 'Wazuh Manager & Indexer',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Pull Wazuh alerts from Indexer (port 9200) or Manager API (port 55000) and dispatch Active Response containment.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'Wazuh Manager API URL', type: 'url', required: true, placeholder: 'https://wazuh.internal:55000' },
      { name: 'indexer_url', label: 'Wazuh Indexer URL (optional, port 9200)', type: 'url', required: false, placeholder: 'https://wazuh.internal:9200' },
      { name: 'index_pattern', label: 'Alert Index Pattern', type: 'text', default: 'wazuh-alerts-*' },
      { name: 'username', label: 'API / Indexer Username', type: 'text', required: true },
      { name: 'password', label: 'API / Indexer Password', type: 'password', required: true },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'gcp-secops',
    name: 'Google SecOps (Chronicle)',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    logo: googleSecopsLogo,
    license: 'Apache-2.0',
    description: 'Query UDM security events, detection rules, and investigations in Google SecOps.',
    fields: [
      { name: 'url', label: 'Chronicle Region URL', type: 'url', required: true, placeholder: 'https://backstory.googleapis.com' },
      { name: 'credentials_json', label: 'Service Account JSON', type: 'password', required: true }
    ]
  },
  {
    id: 'azure-sentinel',
    name: 'Microsoft Sentinel',
    category: 'SIEM / Data Lake',
    transport: 'http',
    logo: microsoftEntraIdLogo,
    license: 'Apache-2.0',
    description: 'Query Microsoft Sentinel incidents and KQL data lake over official MCP.',
    fields: [
      { name: 'url', label: 'Sentinel MCP Endpoint', type: 'url', required: true, default: 'https://sentinelmcp.microsoft.com/v1/mcp' },
      { name: 'api_token', label: 'Entra OAuth Bearer Token', type: 'password', required: true }
    ]
  },
  {
    id: 'security-detections',
    name: 'Security Detections MCP',
    category: 'SIEM / Data Lake',
    transport: 'stdio',
    license: 'Apache-2.0',
    description: 'Searches 30,000+ Sigma, Splunk ESCU, Elastic, and KQL rules for gap analysis.',
    fields: [
      { name: 'command', label: 'Command', type: 'text', required: true, default: 'npx' },
      { name: 'args_csv', label: 'Arguments (comma-separated)', type: 'text', default: '-y,security-detections-mcp@3.3.4' }
    ]
  },

  // --- EDR / XDR ---
  {
    id: 'microsoft-defender',
    name: 'Microsoft Defender XDR',
    category: 'EDR / XDR',
    transport: 'vendor_slice',
    logo: microsoftDefenderLogo,
    license: 'Apache-2.0',
    description: 'Query Defender alerts, device context, and Vulnerability Management via Microsoft Graph.',
    proxy_supported: true,
    fields: [
      { name: 'tenant_id', label: 'Azure Tenant ID', type: 'text', required: true },
      { name: 'client_id', label: 'App Client ID', type: 'text', required: true },
      { name: 'client_secret', label: 'Client Secret', type: 'password', required: true }
    ]
  },
  {
    id: 'crowdstrike-api',
    name: 'CrowdStrike Falcon (REST API + Containment)',
    category: 'EDR / XDR',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Pull Falcon Alerts/Detections via OAuth2 REST API and dispatch 4-Eyes host containment (contain / lift_containment).',
    docs_url: 'https://falcon.crowdstrike.com/documentation',
    proxy_supported: true,
    fields: [
      { name: 'base_url', label: 'Falcon API Base URL', type: 'url', required: true, default: 'https://api.crowdstrike.com', placeholder: 'https://api.crowdstrike.com (or us-2 / eu-1)' },
      { name: 'client_id', label: 'OAuth2 Client ID', type: 'password', required: true },
      { name: 'client_secret', label: 'OAuth2 Client Secret', type: 'password', required: true },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'crowdstrike',
    name: 'CrowdStrike Falcon (Remote HTTPS MCP)',
    category: 'EDR / XDR',
    transport: 'http',
    license: 'Apache-2.0',
    description: 'Connect to CrowdStrike Hosted Remote MCP over Streamable HTTP/HTTPS with automatic OAuth2 token exchange (zero STDIO).',
    fields: [
      { name: 'url', label: 'MCP Endpoint URL (HTTPS)', type: 'url', required: true, default: 'https://mcp.us-2.crowdstrike.com/v1' },
      { name: 'client_id', label: 'OAuth2 Client ID', type: 'text', required: false },
      { name: 'client_secret', label: 'OAuth2 Client Secret', type: 'password', required: false },
      { name: 'oauth_token_url', label: 'OAuth2 Token URL (optional, auto-derived)', type: 'url', required: false, placeholder: 'https://api.us-2.crowdstrike.com/oauth2/token' },
      { name: 'api_token', label: 'Static Bearer Token / API Key (optional override)', type: 'password', required: false },
      { name: 'auth_header', label: 'Auth Header (Authorization / X-API-Key)', type: 'text', default: 'Authorization' },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'extrahop',
    name: 'ExtraHop Reveal(x) NDR',
    category: 'Network / NDR',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Pull real-time NDR detections, offender/victim participants, risk scores, and MITRE mappings from ExtraHop Reveal(x).',
    proxy_supported: true,
    fields: [
      { name: 'base_url', label: 'ExtraHop Reveal(x) Base URL', type: 'url', required: true, placeholder: 'https://extrahop.internal (or Reveal(x) 360 URL)' },
      { name: 'api_key', label: 'API Key (On-Prem)', type: 'password', required: false, placeholder: 'Optional if using OAuth2 below' },
      { name: 'client_id', label: 'OAuth2 Client ID (360)', type: 'password', required: false },
      { name: 'client_secret', label: 'OAuth2 Client Secret (360)', type: 'password', required: false },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'graylog',
    name: 'Graylog SIEM',
    category: 'SIEM / Data Lake',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Pull log search results from Graylog REST API (/api/search/universal/relative).',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'Graylog Base URL', type: 'url', required: true, placeholder: 'https://graylog.internal:9000' },
      { name: 'api_token', label: 'API Token', type: 'password', required: false },
      { name: 'username', label: 'Username (optional)', type: 'text', required: false },
      { name: 'password', label: 'Password (optional)', type: 'password', required: false },
      { name: 'query', label: 'Search Query', type: 'text', default: '*' },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'firewall-webhook',
    name: 'Firewall / SOAR Containment Webhook',
    category: 'SOAR / Containment',
    transport: 'vendor_slice',
    license: 'AGPL-3.0',
    description: 'Dispatch quorum-approved 4-Eyes containment actions (block_ip, isolate_host, disable_user) via HTTPS webhook with Idempotency-Key.',
    fields: [
      { name: 'base_url', label: 'Webhook Base URL', type: 'url', required: true, placeholder: 'https://soar.internal' },
      { name: 'action_path', label: 'Action Path', type: 'text', default: '/api/v1/actions/contain' },
      { name: 'api_token', label: 'Bearer Token', type: 'password', required: false },
      { name: 'verify_tls', label: 'Verify TLS Certificates', type: 'boolean', default: true }
    ]
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Auto-enrich suspicious IPv4/IPv6 addresses with AbuseIPDB confidence scores and report counts.',
    fields: [
      { name: 'api_key', label: 'AbuseIPDB API Key', type: 'password', required: true },
      { name: 'base_url', label: 'Base URL', type: 'url', default: 'https://api.abuseipdb.com/api/v2' }
    ]
  },
  {
    id: 'greynoise',
    name: 'GreyNoise',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Classify internet scanners (malicious vs benign noise) via GreyNoise Community API.',
    fields: [
      { name: 'api_key', label: 'GreyNoise API Key', type: 'password', required: true },
      { name: 'base_url', label: 'Base URL', type: 'url', default: 'https://api.greynoise.io/v3/community' }
    ]
  },
  {
    id: 'otx',
    name: 'AlienVault OTX (BYOK)',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Enrich IP, domain, and file hashes against AlienVault OTX threat pulses.',
    fields: [
      { name: 'api_key', label: 'OTX API Key', type: 'password', required: true },
      { name: 'base_url', label: 'Base URL', type: 'url', default: 'https://otx.alienvault.com/api/v1' }
    ]
  },
  {
    id: 'sentinelone',
    name: 'SentinelOne (Purple MCP)',
    category: 'EDR / XDR',
    transport: 'stdio',
    logo: sentineloneLogo,
    license: 'Apache-2.0',
    description: 'Read-only Purple AI MCP for alerts, assets, and vulnerabilities.',
    fields: [
      { name: 'url', label: 'Console Base URL', type: 'url', required: true, placeholder: 'https://your-tenant.sentinelone.net' },
      { name: 'api_token', label: 'API Token', type: 'password', required: true }
    ]
  },

  // --- Threat Intelligence ---
  {
    id: 'virustotal',
    name: 'VirusTotal',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    logo: virustotalLogo,
    license: 'Apache-2.0',
    description: 'Enrich file hashes, URLs, domains, and IPs against VirusTotal threat intelligence.',
    docs_url: 'https://developers.virustotal.com',
    proxy_supported: true,
    fields: [{ name: 'api_key', label: 'API Key', type: 'password', required: true }]
  },
  {
    id: 'misp',
    name: 'MISP',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Connect to MISP for threat sharing, IOC enrichment, and event correlation.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'MISP Server URL', type: 'url', required: true, placeholder: 'https://misp.internal' },
      { name: 'api_key', label: 'API Key', type: 'password', required: true }
    ]
  },
  {
    id: 'opencti',
    name: 'OpenCTI',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Look up observables, threat actors, malware, and ATT&CK relationships in OpenCTI.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'OpenCTI URL', type: 'url', required: true, placeholder: 'https://opencti.internal' },
      { name: 'api_token', label: 'API Token', type: 'password', required: true }
    ]
  },
  {
    id: 'shodan',
    name: 'Shodan',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Check internet-exposed ports, banners, and services on suspect IPs.',
    fields: [{ name: 'api_key', label: 'API Key', type: 'password', required: true }]
  },
  {
    id: 'alienvault-otx',
    name: 'AlienVault OTX',
    category: 'Threat Intelligence',
    transport: 'vendor_slice',
    license: 'Apache-2.0',
    description: 'Query community threat pulses and IOCs from AlienVault Open Threat Exchange.',
    fields: [{ name: 'api_key', label: 'OTX API Key', type: 'password', required: true }]
  },

  // --- Cloud & Network ---
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    category: 'Network Security',
    transport: 'vendor_slice',
    logo: cloudflareLogo,
    license: 'Apache-2.0',
    description: 'Inspect WAF events, DNS security logs, and edge firewall telemetry.',
    fields: [
      { name: 'account_id', label: 'Account ID', type: 'text', required: true },
      { name: 'api_token', label: 'API Token', type: 'password', required: true }
    ]
  },
  {
    id: 'palo-alto',
    name: 'Palo Alto Networks',
    category: 'Network Security',
    transport: 'vendor_slice',
    logo: paloaltoLogo,
    license: 'Apache-2.0',
    description: 'Read threat logs from PAN-OS firewalls and queue IP block proposals.',
    proxy_supported: true,
    fields: [
      { name: 'url', label: 'Firewall URL', type: 'url', required: true, placeholder: 'https://panos.internal' },
      { name: 'api_key', label: 'API Key', type: 'password', required: true }
    ]
  },
  {
    id: 'gcp-scc',
    name: 'Google Security Command Center',
    category: 'Cloud Security',
    transport: 'vendor_slice',
    logo: googleLogo,
    license: 'Apache-2.0',
    description: 'Cloud asset inventory, posture findings, and vulnerability alerts from GCP SCC.',
    fields: [
      { name: 'project_id', label: 'GCP Project ID', type: 'text', required: true },
      { name: 'credentials_json', label: 'Service Account JSON', type: 'password', required: true }
    ]
  },

  // --- Identity & Access ---
  {
    id: 'okta',
    name: 'Okta',
    category: 'Identity & Access',
    transport: 'stdio',
    logo: oktaLogo,
    license: 'Apache-2.0',
    description: 'Query Okta system logs, suspicious sign-ins, and user lifecycle status.',
    fields: [
      { name: 'domain', label: 'Okta Domain', type: 'text', required: true, placeholder: 'acme.okta.com' },
      { name: 'api_token', label: 'API Token', type: 'password', required: true }
    ]
  },
  {
    id: 'azure-ad',
    name: 'Microsoft Entra ID',
    category: 'Identity & Access',
    transport: 'vendor_slice',
    logo: microsoftEntraIdLogo,
    license: 'Apache-2.0',
    description: 'Read Entra ID sign-in logs, risky users, and apps (disable_user stays 4-Eyes gated).',
    fields: [
      { name: 'tenant_id', label: 'Tenant ID', type: 'text', required: true },
      { name: 'client_id', label: 'Client ID', type: 'text', required: true },
      { name: 'client_secret', label: 'Client Secret', type: 'password', required: true }
    ]
  },

  // --- Incident Management & Reference ---
  {
    id: 'jira',
    name: 'Atlassian Jira',
    category: 'Incident Management',
    transport: 'http',
    logo: jiraLogo,
    license: 'Apache-2.0',
    description: 'Create and track incident tickets using Atlassian Rovo MCP Server.',
    fields: [
      { name: 'url', label: 'Jira / Rovo MCP URL', type: 'url', required: true, default: 'https://mcp.atlassian.com/v1/mcp' },
      { name: 'api_token', label: 'API Token', type: 'password', required: true }
    ]
  },
  {
    id: 'pagerduty',
    name: 'PagerDuty',
    category: 'Incident Management',
    transport: 'stdio',
    logo: pagerdutyLogo,
    license: 'Apache-2.0',
    description: 'Trigger and escalate on-call incidents via official pagerduty-mcp.',
    fields: [{ name: 'api_key', label: 'User API Key', type: 'password', required: true }]
  },
  {
    id: 'slack',
    name: 'Slack',
    category: 'Incident Management',
    transport: 'vendor_slice',
    logo: slackLogo,
    license: 'Apache-2.0',
    description: 'Send investigation verdicts and HITL approval notifications to SOC channels.',
    fields: [
      { name: 'api_token', label: 'Bot Token (xoxb-...)', type: 'password', required: true },
      { name: 'channel', label: 'Default Channel', type: 'text', placeholder: '#soc-alerts' }
    ]
  },
  {
    id: 'microsoft-teams',
    name: 'Microsoft Teams',
    category: 'Incident Management',
    transport: 'webhook',
    logo: microsoftTeamsLogo,
    license: 'Apache-2.0',
    description: 'Post case updates and approval requests to Microsoft Teams channels.',
    fields: [{ name: 'url', label: 'Webhook URL', type: 'url', required: true }]
  },
  {
    id: 'github',
    name: 'GitHub',
    category: 'Reference / Platform',
    transport: 'stdio',
    logo: githubLogo,
    license: 'Apache-2.0',
    description: 'Access repositories, detection rules as code, issues, and PRs via official MCP server.',
    docs_url: 'https://docs.github.com/en/rest',
    fields: [{ name: 'token', label: 'Personal Access Token', type: 'password', required: true, placeholder: 'ghp_...' }]
  }
]

export const CATALOG_CATEGORIES = Array.from(new Set(INTEGRATION_CATALOG.map((i) => i.category)))

export function findCatalogItem(id: string, baseId?: string | null): IntegrationMetadata | undefined {
  return INTEGRATION_CATALOG.find((i) => i.id === id) || (baseId ? INTEGRATION_CATALOG.find((i) => i.id === baseId) : undefined)
}
