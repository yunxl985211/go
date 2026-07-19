import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, URL } from 'node:url';

// 无影 (Shadowless) 前端 Vite 配置
// 集成 Wails: dev server 监听 5173 端口,strictPort=false 允许端口回退,
// 实际运行时由 `wails dev` 注入后端绑定。
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: false,
  },
  build: {
    outDir: 'dist',
    // 保留后端 embed 占位资源,仅覆盖构建产物
    emptyOutDir: false,
    target: 'es2020',
  },
  clearScreen: false,
});
