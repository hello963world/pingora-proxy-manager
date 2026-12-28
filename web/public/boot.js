/* Boot paint: apply stored theme/lang before first paint so there is
   no flash of wrong theme or direction. External same-origin file
   (not inline) so the panel CSP needs no script hash and stays
   script-src 'self'. Loaded synchronously from index.html <head>. */
(function () {
	try {
		var stored = localStorage.getItem("ppm_theme");
		var theme = stored || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
		document.documentElement.dataset.theme = theme;
		var lang = localStorage.getItem("ppm_lang");
		if (lang === "fa" || lang === "en") {
			document.documentElement.lang = lang;
			document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
		}
	} catch (e) {}
})();
