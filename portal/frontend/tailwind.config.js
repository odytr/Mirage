/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    './index.html',
    './src/**/*.{vue,js}',
  ],
  theme: {
    extend: {
      colors: {
        surface: {
          900: '#06080d',   // page background
          800: '#0a0d14',   // card / sidebar background
          700: '#10141f',   // hover / elevated surfaces
          600: '#171c2b',   // borders / dividers
        },
        accent: {
          500: '#0e7490',   // darker cyan - primary interactive
          400: '#0891b2',   // medium cyan
        },
        danger: {
          500: '#dc2626',
          400: '#f87171',
        },
        warning: {
          500: '#c2410c',
          400: '#fb923c',
        },
        success: {
          500: '#16a34a',
          400: '#86efac',
        },
      },
    },
  },
  plugins: [],
}
