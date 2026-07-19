import { FC } from 'react';
import { Menu } from 'antd';
import type { MenuProps } from 'antd';
import {
  DashboardOutlined,
  RadarChartOutlined,
  EyeOutlined,
  FileTextOutlined,
  SecurityScanOutlined,
  ApartmentOutlined,
  ApiOutlined,
  ToolOutlined,
  PieChartOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useNavigate, useLocation } from 'react-router-dom';
import { useThemeStore } from '../store/theme';

type MenuItem = Required<MenuProps>['items'][number];

// 10 大模块导航
const menuItems: MenuItem[] = [
  { key: '/dashboard', icon: <DashboardOutlined />, label: '仪表盘' },
  { key: '/active-scan', icon: <RadarChartOutlined />, label: '主动扫描' },
  { key: '/passive-listen', icon: <EyeOutlined />, label: '被动监听' },
  { key: '/realtime-logs', icon: <FileTextOutlined />, label: '实时日志' },
  { key: '/waf-bypass', icon: <SecurityScanOutlined />, label: 'WAF绕过' },
  { key: '/tunnels', icon: <ApartmentOutlined />, label: '隧道管理' },
  { key: '/protocol-inspector', icon: <ApiOutlined />, label: '协议检查器' },
  { key: '/codec-toolbox', icon: <ToolOutlined />, label: '编解码工具箱' },
  { key: '/reports', icon: <PieChartOutlined />, label: '报告' },
  { key: '/settings', icon: <SettingOutlined />, label: '设置' },
];

const Sidebar: FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const mode = useThemeStore((s) => s.mode);

  const segments = location.pathname.split('/').filter(Boolean);
  const selectedKey = segments.length > 0 ? `/${segments[0]}` : '/dashboard';

  return (
    <Menu
      theme={mode}
      mode="inline"
      selectedKeys={[selectedKey]}
      items={menuItems}
      onClick={({ key }) => navigate(key)}
    />
  );
};

export { Sidebar };
