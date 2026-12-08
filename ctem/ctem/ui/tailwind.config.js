/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        ctem: {
          bg: "#0b1120",
          panel: "#111827",
          accent: "#06b6d4",
          p1: "#ef4444",
          p2: "#f97316",
          p3: "#eab308",
          p4: "#3b82f6",
        },
      },
    },
  },
  plugins: [],
};
