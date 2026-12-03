import { defineConfig } from 'vite';
import { fileURLToPath } from 'node:url';
import yaml from '@rollup/plugin-yaml';

export default defineConfig({
  root: fileURLToPath(new URL('.', import.meta.url)),
  plugins: [
    yaml({
      transform(data) {
        return data === null ? {} : undefined;
      },
    }),
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
  },
});
