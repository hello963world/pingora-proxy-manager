import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import SmoothScroll from "./components/SmoothScroll";
import { LocaleProvider } from "./context/LocaleContext";
import { ToastProvider } from "./context/ToastContext";
import "lenis/dist/lenis.css";
import "./app.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
	<React.StrictMode>
		<BrowserRouter>
			<LocaleProvider>
				<ToastProvider>
					<SmoothScroll />
					<App />
				</ToastProvider>
			</LocaleProvider>
		</BrowserRouter>
	</React.StrictMode>,
);
