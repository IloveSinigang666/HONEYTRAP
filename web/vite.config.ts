import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, URL } from 'node:url';

// Point API_TARGET/WS_TARGET at the Go backend (http://localhost:8088) to run
// the dashboard against PostgreSQL; defaults target the TypeScript mock.
const apiTarget = process.env.API_TARGET ?? 'http://localhost:4001';
const wsTarget = process.env.WS_TARGET ?? 'ws://localhost:4001';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': apiTarget,
      '/stream': { target: wsTarget, ws: true },
    },
  },
  build: {
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor-react': ['react', 'react-dom', 'react-router-dom'],
          'vendor-charts': ['recharts'],
          'vendor-data': ['@tanstack/react-query', '@tanstack/react-table'],
        },
      },
    },
  },
});
