import type { SourceFileType } from '@/src/types/vulnlens';

export interface SampleSandboxFile {
  filename: string;
  fileType: SourceFileType;
  content: string;
}

export const SAMPLE_ENTERPRISE_FILES: SampleSandboxFile[] = [
  {
    filename: 'pom.xml',
    fileType: 'pom.xml',
    content: `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.meridian.payments</groupId>
  <artifactId>ledger-core-service</artifactId>
  <version>4.12.0</version>

  <properties>
    <java.version>17</java.version>
    <log4j2.version>2.14.1</log4j2.version>
    <commons-text.version>1.9</commons-text.version>
    <spring-security.version>5.6.3</spring-security.version>
    <snakeyaml.version>2.2</snakeyaml.version>
    <jackson.version>2.15.3</jackson.version>
    <netty.version>4.1.94.Final</netty.version>
  </properties>

  <dependencies>
    <!-- Active VIT + CISA KEV -->
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j2.version}</version>
    </dependency>

    <!-- Predicted Early Warning (Pre-VIT) + CISA KEV -->
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>\${commons-text.version}</version>
    </dependency>

    <!-- Predicted Early Warning (Pre-VIT) -->
    <dependency>
      <groupId>org.springframework.security</groupId>
      <artifactId>spring-security-web</artifactId>
      <version>\${spring-security.version}</version>
    </dependency>

    <!-- Active VIT + CISA KEV (HTTP/2 Rapid Reset) -->
    <dependency>
      <groupId>io.netty</groupId>
      <artifactId>netty-codec-http2</artifactId>
      <version>\${netty.version}</version>
    </dependency>

    <!-- BUILD DRIFT: Patched to 2.2 in Git pom.xml, but VIT & JFrog Xray still report 1.33 in prod -->
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>\${snakeyaml.version}</version>
    </dependency>

    <!-- BUILD DRIFT: Patched to 2.15.3 in Git pom.xml, but JFrog Xray artifact still bundles 2.13.4 -->
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>\${jackson.version}</version>
    </dependency>

    <!-- Test-only dependency -->
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>`,
  },
  {
    filename: 'package.json',
    fileType: 'package.json',
    content: `{
  "name": "@meridian/payments-portal-bff",
  "version": "2.8.1",
  "private": true,
  "dependencies": {
    "axios": "^1.5.1",
    "express": "4.18.2",
    "jsonwebtoken": "8.5.1",
    "lodash": "4.17.21"
  },
  "devDependencies": {
    "minimist": "1.2.5",
    "typescript": "5.6.3",
    "vitest": "2.1.4"
  }
}`,
  },
  {
    filename: 'requirements.txt',
    fileType: 'requirements.txt',
    content: `# Fraud Scoring ML Sidecar Dependencies
cryptography==41.0.7
urllib3==2.0.7
jinja2==3.1.3
requests==2.32.3
pydantic==2.9.2
`,
  },
  {
    filename: 'Dockerfile',
    fileType: 'Dockerfile',
    content: `# Multi-stage Enterprise Payments Portal + JVM Sidecar
FROM node:16-alpine AS frontend-builder
WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .
RUN npm run build

FROM openjdk:11-jre-slim AS runtime
WORKDIR /opt/meridian
COPY target/ledger-core-service.jar app.jar
COPY --from=frontend-builder /app/dist ./static
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
`,
  },
  {
    filename: 'servicenow-vit-export.csv',
    fileType: 'servicenow-vit',
    content: `Number,Vulnerability,Configuration Item,Risk Rating,Assignment Group,State,Package,Detected Version,Fixed Version,Due Date,First Found
VIT0041821,CVE-2021-44228,prod-ledger-core-svc-01,Critical,Payments-Core-AppSec,Open,org.apache.logging.log4j:log4j-core,2.14.1,2.17.1,2026-12-08,2026-10-28
VIT0041845,CVE-2022-1471,prod-ledger-core-svc-01,Critical,Payments-Core-AppSec,Under Investigation,org.yaml:snakeyaml,1.33,2.0,2026-12-22,2026-11-12
VIT0041904,CVE-2023-44487,prod-ledger-core-svc-01,High,Payments-Platform-SRE,Open,io.netty:netty-codec-http2,4.1.94.Final,4.1.100.Final,2026-12-26,2026-11-18
VIT0041932,CVE-2022-23529,prod-payments-portal-bff,High,Web-Experience-Eng,Open,jsonwebtoken,8.5.1,9.0.0,2027-01-05,2026-11-24
VIT0041988,CVE-2021-23337,prod-payments-portal-bff,High,Web-Experience-Eng,Awaiting Implementation,lodash,4.17.15,4.17.21,2026-12-12,2026-11-01
VIT0042015,CVE-2024-26130,prod-fraud-ml-sidecar,High,ML-Risk-Engineering,Open,cryptography,41.0.7,42.0.4,2027-01-12,2026-12-02
`,
  },
  {
    filename: 'jfrog-xray-artifact-scan.json',
    fileType: 'jfrog-xray',
    content: JSON.stringify(
      {
        scanner: 'JFrog Xray',
        artifact: 'artifactory.meridian.internal/payments-docker-prod/ledger-core-service:4.11.8-rc2',
        scanned_at: '2026-02-17T22:40:00Z',
        vulnerabilities: [
          {
            cves: [{ cve: 'CVE-2022-1471' }],
            severity: 'Critical',
            components: {
              'gav://org.yaml:snakeyaml:1.33': {
                fixed_versions: ['2.0'],
                impact_paths: [['ledger-core-service:4.11.8', 'org.yaml:snakeyaml:1.33']],
              },
            },
          },
          {
            cves: [{ cve: 'CVE-2022-42003' }],
            severity: 'High',
            components: {
              'gav://com.fasterxml.jackson.core:jackson-databind:2.13.4': {
                fixed_versions: ['2.14.0'],
                impact_paths: [['ledger-core-service:4.11.8', 'com.fasterxml.jackson.core:jackson-databind:2.13.4']],
              },
            },
          },
          {
            cves: [{ cve: 'CVE-2021-44228' }],
            severity: 'Critical',
            components: {
              'gav://org.apache.logging.log4j:log4j-core:2.14.1': {
                fixed_versions: ['2.17.1'],
                impact_paths: [['ledger-core-service:4.11.8', 'org.apache.logging.log4j:log4j-core:2.14.1']],
              },
            },
          },
          {
            cves: [{ cve: 'CVE-2021-23337' }],
            severity: 'High',
            components: {
              'npm://lodash:4.17.15': {
                fixed_versions: ['4.17.21'],
                impact_paths: [['payments-portal-bff:2.7.9', 'lodash:4.17.15']],
              },
            },
          },
        ],
      },
      null,
      2
    ),
  },
];
