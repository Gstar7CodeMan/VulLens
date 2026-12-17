export type Ecosystem =
  | 'Maven'
  | 'npm'
  | 'PyPI'
  | 'Docker'
  | 'Go'
  | 'crates.io'
  | 'NuGet'
  | 'Debian'
  | 'Alpine'
  | 'Cloud / IaC';

export type RadarEcosystem =
  | 'npm'
  | 'PyPI'
  | 'Maven'
  | 'Go'
  | 'crates.io'
  | 'NuGet'
  | 'Debian'
  | 'Alpine'
  | 'Cloud / IaC';

export type UserRole = 'dev' | 'architect' | 'po' | 'manager' | 'seceng';

export type ThemeMode = 'light' | 'dark';

export type IntelligenceSource = 'UNIFIED' | 'GHSA' | 'OSV' | 'NVD' | 'CISA_KEV';

export type RefreshIntervalMinutes = 0 | 5 | 15 | 30;

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type LifecycleState =
  | 'PREDICTED_EARLY'
  | 'ACTIVE_VIT'
  | 'BUILD_DRIFT'
  | 'BASE_IMAGE_RISK';

export type NetworkMode = 'LIVE_OSV' | 'AIR_GAPPED';

export type TriageStatus = 'OPEN' | 'IN_PROGRESS' | 'MITIGATED' | 'ACCEPTED_RISK' | 'FALSE_POSITIVE';

export type SourceFileType =
  | 'pom.xml'
  | 'build.gradle'
  | 'csproj'
  | 'package.json'
  | 'package-lock.json'
  | 'pnpm-lock.yaml'
  | 'bun.lock'
  | 'requirements.txt'
  | 'poetry.lock'
  | 'go.mod'
  | 'Cargo.lock'
  | 'Dockerfile'
  | 'container-yaml'
  | 'terraform-hcl'
  | 'cyclonedx-sbom'
  | 'cyclonedx-xml'
  | 'spdx-sbom'
  | 'owasp-dc-xml'
  | 'trivy-json'
  | 'grype-json'
  | 'sarif'
  | 'scanner-json'
  | 'servicenow-vit'
  | 'jfrog-xray'
  | 'prisma-cloud'
  | 'cisa-kev';

export interface TechStackProfile {
  id: string;
  name: string;
  description: string;
  ecosystems: RadarEcosystem[];
  keywords?: string[];
  isBuiltIn?: boolean;
}

export interface RadarVulnerability {
  id: string;
  cveId: string;
  advisoryId: string;
  source: 'GHSA' | 'OSV' | 'NVD' | 'CISA_KEV';
  title: string;
  summary: string;
  ecosystem: RadarEcosystem;
  packageName: string;
  affectedRange: string;
  fixedVersion?: string;
  severity: Severity;
  cvssScore: number;
  epssScore: number; // 0.0 - 1.0
  epssPercentile: number; // 0 - 100
  cweIds: string[];
  owaspCategory: string;
  owaspName: string;
  owaspAsvs: string;
  publishedAt: string;
  modifiedAt: string;
  kevEntry?: CisaKevEntry;
  references: Array<{ type: string; url: string }>;
  matchedRuleId?: string;
}

export interface ParsedPackage {
  id: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  rawVersion?: string;
  scope: 'runtime' | 'dev';
  sourceFile: string;
  sourceType: SourceFileType;
  lineNumber?: number;
  resolvedFromProperty?: string;
  stageName?: string;
}

export interface ServiceNowVitRecord {
  id: string;
  vitNumber: string;
  cveId: string;
  configurationItem: string;
  riskRating: Severity;
  assignmentGroup: string;
  state: string;
  packageName: string;
  ecosystem?: Ecosystem;
  detectedVersion: string;
  fixedVersion?: string;
  dueDate?: string;
  firstFound?: string;
  sourceFile: string;
}

export interface ArtifactScanRecord {
  id: string;
  scanner:
    | 'JFrog Xray'
    | 'Prisma Cloud'
    | 'Trivy'
    | 'Grype'
    | 'CycloneDX VEX'
    | 'SARIF'
    | 'Snyk'
    | 'npm audit'
    | 'OWASP Dependency-Check'
    | 'Scanner JSON';
  artifactName: string;
  packageName: string;
  ecosystem: Ecosystem;
  detectedVersion: string;
  cveId?: string;
  fixedVersion?: string;
  severity?: Severity;
  baseImage?: string;
  sourceFile: string;
}

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: 'Known' | 'Unknown' | string;
  notes: string;
  cwes?: string[];
}

export interface CisaKevCatalog {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: CisaKevEntry[];
}

export interface OsvAffectedRange {
  type: 'SEMVER' | 'ECOSYSTEM' | 'GIT';
  events: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
}

export interface OsvAdvisory {
  id: string;
  modified: string;
  published?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
    cvss_score?: number;
    [key: string]: unknown;
  };
  affected?: Array<{
    package: { ecosystem: string; name: string; purl?: string };
    ranges?: OsvAffectedRange[];
    versions?: string[];
  }>;
  references?: Array<{ type: string; url: string }>;
  source?: 'OSV_LIVE' | 'OSV_CACHE' | 'BUNDLED_SNAPSHOT';
}

export interface TriageNote {
  findingId: string;
  status: TriageStatus;
  note: string;
  owner?: string;
  updatedAt: string;
}

export interface CorrelatedFinding {
  id: string;
  advisoryId: string;
  cveId: string;
  aliases: string[];
  title: string;
  summary: string;
  ecosystem: Ecosystem;
  packageName: string;
  scope: 'runtime' | 'dev';
  manifestVersion?: string;
  artifactVersion?: string;
  vitVersion?: string;
  fixedVersion?: string;
  affectedRange?: string;
  manifestSource?: string;
  artifactSource?: string;
  lifecycleState: LifecycleState;
  severity: Severity;
  cvssScore: number;
  epssScore?: number;
  epssPercentile?: number;
  cweIds: string[];
  owaspCategory: string;
  owaspName: string;
  owaspAsvs?: string;
  kevEntry?: CisaKevEntry;
  vitRecord?: ServiceNowVitRecord;
  artifactRecord?: ArtifactScanRecord;
  advisorySource: 'OSV_LIVE' | 'OSV_CACHE' | 'BUNDLED_SNAPSHOT' | 'VIT_ONLY' | 'BASE_IMAGE_ENGINE';
  references: Array<{ type: string; url: string }>;
  manifestDiff?: {
    filename: string;
    language: 'xml' | 'json' | 'dockerfile' | 'text' | 'gradle';
    before: string;
    after: string;
  };
  matchedRuleId?: string;
  firstFoundAt?: string;
  firstFoundSource?: 'ServiceNow VIT' | 'OSV Published' | 'CISA KEV' | 'Local Scan';
  publishedAt?: string;
  agingDays: number;
  slaDueDate?: string;
  slaDaysRemaining?: number;
  fixEffort: 'Quick Patch' | 'Major Upgrade' | 'CI Rebuild' | 'Base Image Upgrade' | 'Manual Review';
  baseImageDetail?: {
    currentTag: string;
    recommendedTag: string;
    eolDate?: string;
    rationale: string;
  };
}

export interface IngestedDocument {
  id: string;
  filename: string;
  fileType: SourceFileType;
  sizeBytes: number;
  uploadedAt: string;
  itemCount: number;
  summary: string;
  rawContent: string;
}

export interface NetworkAuditEntry {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  status: 'ALLOWED_OSV' | 'ALLOWED_INTEL' | 'BLOCKED_AIRGAP' | 'CACHE_HIT';
  payloadSummary: string;
  bytesSent?: number;
}

export interface SecurityVerificationPlaybook {
  toolLabel: string;
  attackerVector: string;
  safeVerificationTest: string;
  expectedHardenedResult: string;
  defensePrinciple: string;
}

export interface SecureCodingRule {
  id: string;
  language: 'java-spring' | 'typescript-node' | 'python-api' | 'dockerfile' | 'cloud-iac';
  framework: string;
  title: string;
  cweId: string;
  owaspId: string;
  severity: Severity;
  relatedPackages: string[];
  relatedCves: string[];
  summary: string;
  impact: string;
  remediationChecklist: string[];
  vulnerableCode: string;
  remediatedCode: string;
  manifestUpgrade?: {
    filename: string;
    before: string;
    after: string;
  };
  securityVerification?: SecurityVerificationPlaybook;
}

export interface OwaspCategoryMapping {
  id: string;
  name: string;
  shortName: string;
  asvsChapter?: string;
  description: string;
  cwes: string[];
  verificationChecklist: string[];
}

export interface WorkspaceSnapshot {
  version: string;
  exportedAt: string;
  workspaceName: string;
  networkMode: NetworkMode;
  userRole?: UserRole;
  themeMode?: ThemeMode;
  alertCvssThreshold?: number;
  browserNotificationsEnabled?: boolean;
  intelligenceSource?: IntelligenceSource;
  refreshIntervalMinutes?: RefreshIntervalMinutes;
  activeProfileId?: string;
  customProfiles?: TechStackProfile[];
  documents: IngestedDocument[];
  packages: ParsedPackage[];
  vitRecords: ServiceNowVitRecord[];
  artifactRecords: ArtifactScanRecord[];
  findings: CorrelatedFinding[];
  triageNotes: Record<string, TriageNote>;
  customKevCatalog?: CisaKevCatalog | null;
}
