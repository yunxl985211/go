import { StrictMode, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { ConfigProvider, theme as antdTheme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import App from './App';
import { useThemeStore } from './store/theme';
import './styles/global.css';

// 在挂载前同步主题属性,避免首屏闪烁
document.documentElement.setAttribute('data-theme', useThemeStore.getState().mode);

const Root = () => {
  const mode = useThemeStore((s) => s.mode);
  const isDark = mode === 'dark';
  const algorithm = isDark ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm;

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', mode);
  }, [mode]);

  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        algorithm,
        components: {
          Layout: {
            headerBg: isDark ? '#1f1f1f' : '#ffffff',
            bodyBg: isDark ? '#141414' : '#f5f5f5',
          },
        },
      }}
    >
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </ConfigProvider>
  );
};

createRoot(document.getElementById('root') as HTMLElement).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
