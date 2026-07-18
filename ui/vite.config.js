/**
 * GOSM Vite 构建配置。
 *
 * 配置项：
 *   - base 路径
 *   - alias @ -> src
 *   - dev server 代理（转发 /api 至 Go 后端）
 *   - build rollupOptions（Electron 生产构建适配）
 */
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { resolve } from 'path'

export default defineConfig({
  // 基础路径，Electron 加载本地文件时使用相对路径
  base: './',

  plugins: [vue()],

  resolve: {
    alias: {
      '@': resolve(__dirname, 'src')
    }
  },

  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      // 开发环境下将 /api 请求代理至 Go 后端
      '/api': {
        target: 'http://127.0.0.1:8421',
        changeOrigin: true
      },
      // WebSocket 代理
      '/ws': {
        target: 'ws://127.0.0.1:8421',
        ws: true,
        changeOrigin: true
      }
    }
  },

  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: {
        main: resolve(__dirname, 'index.html')
      },
      output: {
        entryFileNames: 'assets/[name].js',
        chunkFileNames: 'assets/[name].js',
        assetFileNames: 'assets/[name].[ext]'
      }
    },
    // Electron 环境下放宽 chunk 大小警告
    chunkSizeWarningLimit: 1500
  },

  // 环境变量前缀
  envPrefix: ['VITE_'],

  // 依赖优化
  optimizeDeps: {
    include: ['vue', 'vue-router', 'pinia']
  }
})
