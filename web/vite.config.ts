import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
	plugins: [react(), tailwindcss()],
	resolve: {
		alias: {
			"@": path.resolve(__dirname, "./src"),
		},
	},
	build: {
		/* Vendor chunks split for long-term caching: react/router change
		   rarely, app code changes every wave — returning users keep
		   the vendor bytes. Base UI stays with the shell chunk (lazy),
		   never in the login entry. */
		rolldownOptions: {
			output: {
				codeSplitting: {
					groups: [
						{
							name: "vendor-react",
							test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/,
						},
						{
							name: "vendor-router",
							test: /node_modules[\\/]react-router/,
						},
					],
				},
			},
		},
	},
	server: {
		port: 5173,
		proxy: {
			"/api": {
				target: "http://127.0.0.1:81",
				changeOrigin: true,
			},
		},
	},
});
