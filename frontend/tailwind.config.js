/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0b0f14", panel: "#11161d", panelRaised: "#18202a", line: "#26303c", lineSoft: "#1a212a",
        ink: "#dde3ea", inkDim: "#a3afbd", inkFaint: "#8492a3",
        live: "#35d0c0", liveDim: "#17534e", warn: "#eda23e", warnDim: "#6b4d1f", danger: "#f4788a", dangerDim: "#6b2530",
      },
      fontFamily: {
        display: ['"Space Grotesk Variable"', "sans-serif"],
        mono: ['"IBM Plex Mono"', "monospace"],
      },
    },
  },
};
