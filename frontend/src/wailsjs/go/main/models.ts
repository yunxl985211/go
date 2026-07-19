// 无影 (Shadowless) 后端类型声明
// 对应 backend/types/types.go 中的结构体,JSON tag 与字段名保持一致。
// time.Time → string (ISO 8601),[]byte → Uint8Array,
// map[string]string → Record<string,string>,
// map[string]interface{} / interface{} → Record<string,unknown> / unknown。

export interface EvasionStep {
  type: string;
  params: Record<string, unknown>;
}

export interface EvasionPipeline {
  steps: EvasionStep[];
  targetWaf: string;
}

export interface ScanOptions {
  strategy: string;
  concurrency: number;
  timeout: number;
  ports: string;
  plugins: string[];
  proxy: string;
  evasionPipeline: EvasionPipeline;
}

export interface ScanStatus {
  id: string;
  status: string;
  progress: number;
  foundVulns: number;
  currentTarget: string;
  startedAt: string;
  finishedAt: string;
}

export interface Vulnerability {
  id: string;
  scanId: string;
  target: string;
  pluginName: string;
  severity: string;
  title: string;
  description: string;
  evidence: string;
  request: string;
  response: string;
  remediation: string;
  discoveredAt: string;
}

export interface TrafficFilter {
  method: string;
  statusCode: number;
  keyword: string;
}

export interface HTTPTransaction {
  id: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Uint8Array;
  response: string;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBody: Uint8Array;
  timestamp: string;
  hasVuln: boolean;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  module: string;
  message: string;
}

export interface WafInfo {
  name: string;
  confidence: number;
  type: string;
  signature: string;
}

export interface EvasionTestResult {
  success: boolean;
  response: string;
  originalTransformed: boolean;
  notes: string;
}

export interface TunnelConfig {
  type: string;
  localAddr: string;
  remoteAddr: string;
  auth: string;
  options: Record<string, unknown>;
}

export interface TunnelInfo {
  id: string;
  type: string;
  status: string;
  localAddr: string;
  remoteAddr: string;
  createdAt: string;
}

export interface ParsedResult {
  protocol: string;
  fields: Record<string, unknown>;
  tree: unknown;
  hexDump: string;
  raw: Uint8Array;
}

export interface CodecStep {
  name: string;
  direction: string;
  params: Record<string, unknown>;
}

export interface ReportData {
  scanId: string;
  generatedAt: string;
  summary: string;
  vulnerabilities: Vulnerability[];
  stats: Record<string, number>;
}
