import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { PPM_BASE } from "./api/client";
import { LocaleProvider } from "./context/LocaleContext";
import { ToastProvider } from "./context/ToastContext";
import { startPanelVersionWatch } from "./lib/panel-version";
import "./app.css";

/* Auto-refresh onto a new panel build after a server update:
   watches GET /api/health's version (see lib/panel-version.ts). */
startPanelVersionWatch();

ReactDOM.createRoot(document.getElementById("root")!).render(
	<React.StrictMode>
		<BrowserRouter basename={PPM_BASE || undefined}>
			<LocaleProvider>
				<ToastProvider>
					<App />
				</ToastProvider>
			</LocaleProvider>
		</BrowserRouter>
	</React.StrictMode>,
);
