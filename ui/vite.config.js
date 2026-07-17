import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import electron from 'vite-plugin-electron/simple'
import path from 'node:path'

// Gosm 前端 Vite 配置：
// - 集成 Vue3 + Electron 主进程/预加载脚本构建
// - 开发模式下 /api 与 /ws 由本地代理转发至 Go 后端（127.0.0.1:17890）
// - base 设为 './' 便于 Electron 以 file:// 加载本地打包产物
export default defineConfig({
  base: './',
  plugins: [
    vue(),
    electron({
      main: {
        entry: 'electron/main.js',
        vite: {
          build: {
            outDir: 'dist-electron',
            rollupOptions: { external: ['electron'] }
          }
        }
      },
      preload: {
        input: 'electron/preload.js',
        vite: {
          build: { outDir: 'dist-electron' }
        }
      }
    })
  ],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src')
    }
  },
  server: {
    port: 5173,
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:17890',
        changeOrigin: true
      },
      '/ws': {
        target: 'ws://127.0.0.1:17890',
        ws: true,
        changeOrigin: true
      }
    }
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true
  }
})
