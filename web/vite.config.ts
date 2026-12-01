import { defineConfig } from "vite";

export default defineConfig({
  // TSX files use the automatic React JSX runtime.
  oxc: { jsx: { runtime: "automatic", importSource: "react" } },
  build: {
    sourcemap: false,
    outDir: "../dist/web",
    emptyOutDir: true,
    rolldownOptions: {
      onLog(level, log, defaultHandler) {
        // React libraries ship "use client" for server components; it has no effect in this browser-only app.
        if (log.code === "MODULE_LEVEL_DIRECTIVE" && log.message.includes('"use client"')) {
          return;
        }
        defaultHandler(level, log);
      }
    }
  }
});
