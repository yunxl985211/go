// 无影 (Shadowless) 后端绑定 TS 声明
// 对应 backend/app.go 中 App 结构体的方法。每个方法封装为 Promise 返回,
// Go 端的 error 返回值映射为 Promise reject。
// window.go.main.App 由 Wails 运行时在构建/开发时注入。

import type {
  ScanOptions,
  ScanStatus,
  Vulnerability,
  TrafficFilter,
  HTTPTransaction,
  LogEntry,
  WafInfo,
  EvasionPipeline,
  EvasionStep,
  EvasionTestResult,
  TunnelConfig,
  TunnelInfo,
  ParsedResult,
  CodecStep,
  ReportData,
} from './models';

// Go []byte 在前端接受 Uint8Array 或 number[]
type Bytes = Uint8Array | number[];

interface AppBindings {
  StartActiveScan(targets: string[], options: ScanOptions): Promise<string>;
  StopScan(scanID: string): Promise<void>;
  PauseScan(scanID: string): Promise<void>;
  ResumeScan(scanID: string): Promise<void>;
  GetScanStatus(scanID: string): Promise<ScanStatus>;
  GetScanResults(scanID: string): Promise<Vulnerability[]>;
  StartPassiveProxy(port: number, upstreamBurp: boolean, upstreamURL: string): Promise<void>;
  StopPassiveProxy(): Promise<void>;
  GetPassiveTraffic(filter: TrafficFilter): Promise<HTTPTransaction[]>;
  ConnectHttpxPipeline(inputType: string): Promise<void>;
  SubscribeLogs(): Promise<void>;
  GetRecentLogs(count: number): Promise<LogEntry[]>;
  DetectWAF(target: string): Promise<WafInfo>;
  GenerateEvasionPipeline(waf: WafInfo): Promise<EvasionPipeline>;
  TestEvasion(originalReq: Bytes, evasionSteps: EvasionStep[]): Promise<EvasionTestResult>;
  CreateTunnel(tunType: string, config: TunnelConfig): Promise<string>;
  DestroyTunnel(tunnelID: string): Promise<void>;
  ListTunnels(): Promise<TunnelInfo[]>;
  ParseProtocolData(protoName: string, data: Bytes): Promise<ParsedResult>;
  BuildProtocolPacket(protoName: string, fields: Record<string, unknown>): Promise<Uint8Array>;
  EncodeData(chain: CodecStep[], input: Bytes): Promise<Uint8Array>;
  DecodeData(chain: CodecStep[], input: Bytes): Promise<Uint8Array>;
  AutoDetectEncoding(data: Bytes): Promise<CodecStep[]>;
  GenerateReport(scanID: string, format: string): Promise<ReportData>;
  ExportReport(scanID: string, format: string, savePath: string): Promise<void>;
}

interface WailsWindow {
  go?: {
    main?: {
      App?: AppBindings;
    };
  };
}

function getApp(): AppBindings {
  const w = window as unknown as WailsWindow;
  const app = w.go?.main?.App;
  if (!app) {
    throw new Error(
      'Wails 后端绑定 (window.go.main.App) 未注入。请通过 `wails dev` 或 `wails build` 启动应用。',
    );
  }
  return app;
}

export function StartActiveScan(targets: string[], options: ScanOptions): Promise<string> {
  return getApp().StartActiveScan(targets, options);
}

export function StopScan(scanID: string): Promise<void> {
  return getApp().StopScan(scanID);
}

export function PauseScan(scanID: string): Promise<void> {
  return getApp().PauseScan(scanID);
}

export function ResumeScan(scanID: string): Promise<void> {
  return getApp().ResumeScan(scanID);
}

export function GetScanStatus(scanID: string): Promise<ScanStatus> {
  return getApp().GetScanStatus(scanID);
}

export function GetScanResults(scanID: string): Promise<Vulnerability[]> {
  return getApp().GetScanResults(scanID);
}

export function StartPassiveProxy(
  port: number,
  upstreamBurp: boolean,
  upstreamURL: string,
): Promise<void> {
  return getApp().StartPassiveProxy(port, upstreamBurp, upstreamURL);
}

export function StopPassiveProxy(): Promise<void> {
  return getApp().StopPassiveProxy();
}

export function GetPassiveTraffic(filter: TrafficFilter): Promise<HTTPTransaction[]> {
  return getApp().GetPassiveTraffic(filter);
}

export function ConnectHttpxPipeline(inputType: string): Promise<void> {
  return getApp().ConnectHttpxPipeline(inputType);
}

/**
 * SubscribeLogs 订阅实时日志流。
 *
 * 注意: Go 端返回 `<-chan types.LogEntry`,channel 无法直接映射为 Promise。
 * 实际日志条目通过 Wails 运行时事件推送,前端使用 EventsOn 监听对应事件。
 * 本 Promise 仅表示订阅注册是否成功(Go 端返回 error 时 reject)。
 */
export function SubscribeLogs(): Promise<void> {
  return getApp().SubscribeLogs();
}

export function GetRecentLogs(count: number): Promise<LogEntry[]> {
  return getApp().GetRecentLogs(count);
}

export function DetectWAF(target: string): Promise<WafInfo> {
  return getApp().DetectWAF(target);
}

export function GenerateEvasionPipeline(waf: WafInfo): Promise<EvasionPipeline> {
  return getApp().GenerateEvasionPipeline(waf);
}

export function TestEvasion(
  originalReq: Bytes,
  evasionSteps: EvasionStep[],
): Promise<EvasionTestResult> {
  return getApp().TestEvasion(originalReq, evasionSteps);
}

export function CreateTunnel(tunType: string, config: TunnelConfig): Promise<string> {
  return getApp().CreateTunnel(tunType, config);
}

export function DestroyTunnel(tunnelID: string): Promise<void> {
  return getApp().DestroyTunnel(tunnelID);
}

export function ListTunnels(): Promise<TunnelInfo[]> {
  return getApp().ListTunnels();
}

export function ParseProtocolData(protoName: string, data: Bytes): Promise<ParsedResult> {
  return getApp().ParseProtocolData(protoName, data);
}

export function BuildProtocolPacket(
  protoName: string,
  fields: Record<string, unknown>,
): Promise<Uint8Array> {
  return getApp().BuildProtocolPacket(protoName, fields);
}

export function EncodeData(chain: CodecStep[], input: Bytes): Promise<Uint8Array> {
  return getApp().EncodeData(chain, input);
}

export function DecodeData(chain: CodecStep[], input: Bytes): Promise<Uint8Array> {
  return getApp().DecodeData(chain, input);
}

export function AutoDetectEncoding(data: Bytes): Promise<CodecStep[]> {
  return getApp().AutoDetectEncoding(data);
}

export function GenerateReport(scanID: string, format: string): Promise<ReportData> {
  return getApp().GenerateReport(scanID, format);
}

export function ExportReport(scanID: string, format: string, savePath: string): Promise<void> {
  return getApp().ExportReport(scanID, format, savePath);
}
