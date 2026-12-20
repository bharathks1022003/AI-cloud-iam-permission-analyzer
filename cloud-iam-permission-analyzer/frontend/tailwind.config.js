/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#040814',
          900: '#070e22',
          850: '#0b1430',
          800: '#101c40',
          700: '#1a2b5c',
        },
        cyber: {
          cyan: '#00f0ff',
          purple: '#8b5cf6',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      boxShadow: {
        glowCyan: '0 0 24px rgba(0, 240, 255, 0.22)',
        glowPurple: '0 0 24px rgba(139, 92, 246, 0.25)',
      },
    },
  },
  plugins: [],
};
