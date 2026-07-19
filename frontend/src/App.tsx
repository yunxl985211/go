import { FC } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { AppLayout } from './components/Layout';

// 10 大功能模块路由占位
const modules = [
  { path: 'dashboard', label: '仪表盘' },
  { path: 'active-scan', label: '主动扫描' },
  { path: 'passive-listen', label: '被动监听' },
  { path: 'realtime-logs', label: '实时日志' },
  { path: 'waf-bypass', label: 'WAF绕过' },
  { path: 'tunnels', label: '隧道管理' },
  { path: 'protocol-inspector', label: '协议检查器' },
  { path: 'codec-toolbox', label: '编解码工具箱' },
  { path: 'reports', label: '报告' },
  { path: 'settings', label: '设置' },
] as const;

const Placeholder: FC<{ title: string }> = ({ title }) => (
  <div style={{ padding: 24 }}>
    <h2>{title}</h2>
    <p>该模块正在建设中,后续任务将填充实际功能。</p>
  </div>
);

const App: FC = () => {
  return (
    <AppLayout>
      <Routes>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        {modules.map((m) => (
          <Route key={m.path} path={`/${m.path}`} element={<Placeholder title={m.label} />} />
        ))}
        <Route path="*" element={<Placeholder title="404 - 页面未找到" />} />
      </Routes>
    </AppLayout>
  );
};

export default App;
