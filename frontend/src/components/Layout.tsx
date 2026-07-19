import { FC, ReactNode } from 'react';
import { Layout as AntdLayout, Button, Space, Typography } from 'antd';
import { BulbOutlined, BulbFilled } from '@ant-design/icons';
import { Sidebar } from './Sidebar';
import { useThemeStore } from '../store/theme';

const { Header, Sider, Content } = AntdLayout;
const { Title } = Typography;

interface AppLayoutProps {
  children: ReactNode;
}

// 应用整体布局: 左侧 Sidebar + 顶部 Header(含主题切换) + 内容区
const AppLayout: FC<AppLayoutProps> = ({ children }) => {
  const mode = useThemeStore((s) => s.mode);
  const toggle = useThemeStore((s) => s.toggle);
  const isDark = mode === 'dark';

  return (
    <AntdLayout className="app-layout">
      <Sider
        className="app-sidebar"
        width={220}
        theme={mode}
        breakpoint="lg"
        collapsedWidth={0}
        trigger={null}
      >
        <Sidebar />
      </Sider>
      <AntdLayout>
        <Header className="app-header">
          <Title level={4} style={{ margin: 0 }}>
            无影 Shadowless
          </Title>
          <Space>
            <Button
              type="text"
              icon={isDark ? <BulbFilled /> : <BulbOutlined />}
              onClick={toggle}
            >
              {isDark ? '明亮模式' : '暗黑模式'}
            </Button>
          </Space>
        </Header>
        <Content className="app-content">{children}</Content>
      </AntdLayout>
    </AntdLayout>
  );
};

export { AppLayout };
