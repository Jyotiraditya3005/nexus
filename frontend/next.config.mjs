/** @type {import('next').NextConfig} */
const config = {
  output: "export",
  // Emits /agents/index.html, so any static server handles refreshes and deep links.
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
};

export default config;
