/** @type {import('tailwindcss').Config} */
// Raw scale values - the component-level tokens live in src/styles/tokens.ts.
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: '#0f172a',
        panel: '#111c33',
        accent: '#38bdf8',
      },
      fontSize: {
        page: ['20px', { lineHeight: '28px', fontWeight: '600' }],
        section: ['13px', { lineHeight: '18px', fontWeight: '600' }],
        value: ['24px', { lineHeight: '30px', fontWeight: '700' }],
        label: ['11px', { lineHeight: '14px', fontWeight: '500' }],
      },
      spacing: {
        card: '16px',
      },
      boxShadow: {
        card: '0 10px 25px -12px rgb(2 6 23 / 0.45)',
      },
    },
  },
  plugins: [],
}
