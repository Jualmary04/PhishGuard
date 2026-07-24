/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#030712',      // Deep space black
          card: '#111827',      // Dark slate card
          border: '#374151',    // Slate border
          text: '#F3F4F6',      // Bright light gray
          primary: '#2563EB',   // SOC Blue
          accent: '#22C55E',    // Cyber Green
          warning: '#F59E0B',   // Warning Orange
          danger: '#EF4444',    // Threat Red
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
      }
    },
  },
  plugins: [],
}
