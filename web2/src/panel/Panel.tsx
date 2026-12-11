import App from "./App";
import { LocaleProvider } from "./context/LocaleContext";
import { ToastProvider } from "./context/ToastContext";
import { RouterProvider } from "./router";
import "./cf.css";

/**
 * Root of the panel React island — mounted once from
 * src/pages/index.astro via <Panel client:only="react" />.
 * Everything below is plain React (providers + client-side router),
 * behaving exactly like the web/ SPA inside the Astro static shell.
 */
export default function Panel() {
	return (
		<RouterProvider>
			<LocaleProvider>
				<ToastProvider>
					<App />
				</ToastProvider>
			</LocaleProvider>
		</RouterProvider>
	);
}
