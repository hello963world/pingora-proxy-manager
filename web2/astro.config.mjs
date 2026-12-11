// @ts-check
import react from "@astrojs/react";
import { defineConfig } from "astro/config";

// Static shell: Astro emits one HTML page; the whole panel mounts as a
// single React island (client:only) and routes client-side, exactly
// like the SPA in web/. The backend serves dist/ the same way.
export default defineConfig({
	output: "static",
	integrations: [react()],
	server: { port: 5174 },
	vite: {
		server: {
			proxy: {
				"/api": { target: "http://127.0.0.1:81", changeOrigin: true },
			},
		},
	},
});
