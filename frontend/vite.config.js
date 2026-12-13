import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

/**
 * Vite 8 Build & Code-Splitting Configuration
 * Splits React, Three.js/R3F, and GSAP/Lenis into dedicated cacheable vendor chunks.
 */
export default defineConfig({
  // Disable optional Vite DevTools overlay/authorization prompt in dev server
  devtools: false,
  plugins: [tailwindcss(), react()],
  build: {
    target: 'es2020',
    sourcemap: false,
    chunkSizeWarningLimit: 750,
    rolldownOptions: {
      output: {
        manualChunks(id) {
          const normalized = id.replace(/\\/g, '/');
          if (normalized.includes('node_modules/three') || normalized.includes('@react-three')) {
            return 'three';
          }
          if (normalized.includes('node_modules/gsap') || normalized.includes('node_modules/lenis')) {
            return 'gsap';
          }
          if (
            normalized.includes('node_modules/react/') ||
            normalized.includes('node_modules/react-dom/') ||
            normalized.includes('node_modules/react-router') ||
            normalized.includes('node_modules/framer-motion')
          ) {
            return 'react';
          }
          return undefined;
        },
      },
    },
  },
});
