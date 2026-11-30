import type { Config } from 'tailwindcss';

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        page: '#E8E6F0',
        sidebar: {
          DEFAULT: '#17161B',
          hover: '#221F27',
        },
        accent: {
          50: '#EEF3F8',
          100: '#DCE6F0',
          200: '#B9CDE0',
          300: '#8FAECB',
          400: '#5E88AC',
          500: '#3A628A',
          600: '#284C73',
          700: '#1F3C5C',
          800: '#16304B',
          900: '#0F2238',
        },
        ink: {
          DEFAULT: '#202B3C',
          muted: '#64748B',
          faint: '#94A3B8',
        },
        line: {
          DEFAULT: '#E2E6EC',
          subtle: '#EEF1F5',
        },
        danger: '#B45353',
        warning: '#96713C',
        success: '#42806A',
        'danger-soft': '#F7E9E9',
        'warning-soft': '#F5EEE2',
        'success-soft': '#E7F1ED',
        'accent-soft': '#E8EEF5',
        'neutral-soft': '#EEF0F3',
      },
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        frame: '0 24px 60px -12px rgba(32, 43, 60, 0.18), 0 8px 24px -8px rgba(32, 43, 60, 0.08)',
        card: '0 1px 2px rgba(32, 43, 60, 0.04)',
        pop: '0 12px 32px -8px rgba(32, 43, 60, 0.18)',
      },
      keyframes: {
        'fade-in': {
          from: { opacity: '0', transform: 'translateY(-2px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        'slide-in': {
          from: { opacity: '0', transform: 'translateX(12px)' },
          to: { opacity: '1', transform: 'translateX(0)' },
        },
      },
      animation: {
        'fade-in': 'fade-in 0.18s ease-out',
        'slide-in': 'slide-in 0.2s ease-out',
      },
    },
  },
  plugins: [],
} satisfies Config;
