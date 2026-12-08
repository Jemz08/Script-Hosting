import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    target: 'es2022',
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return;
          if (id.includes('firebase') || id.includes('@firebase')) {
            return 'vendor-firebase';
          }
          if (id.includes('shiki') || id.includes('@shikijs') || id.includes('oniguruma')) {
            return 'vendor-shiki';
          }
          if (id.includes('motion') || id.includes('framer-motion') || id.includes('number-flow')) {
            return 'vendor-motion';
          }
          if (
            id.includes('@base-ui') ||
            id.includes('vaul') ||
            id.includes('cmdk') ||
            id.includes('sonner') ||
            id.includes('@radix-ui') ||
            id.includes('@floating-ui')
          ) {
            return 'vendor-ui';
          }
          if (id.includes('lucide-react')) {
            return 'vendor-icons';
          }
          if (id.includes('react') || id.includes('scheduler') || id.includes('zustand')) {
            return 'vendor-react';
          }
        },
      },
    },
  },
});
