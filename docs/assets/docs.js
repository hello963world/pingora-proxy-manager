/* Pingora Proxy Manager — docs shell. Vanilla JS, lazy by design:
   fragments are fetched on first visit and cached per language; the
   search index is fetched only when search is opened. Background is
   the panel's glyph field (AsciiCloud shape=false port). */
(function () {
  "use strict";

  var STR = {
    fa: {
      docs: "مستندات", search: "جستجو", searchPh: "جستجو در مستندات…",
      searchHint: "برای جستجو تایپ کنید", searchLoading: "در حال بارگذاری فهرست جستجو…",
      searchNone: "نتیجه‌ای پیدا نشد", toc: "در این صفحه", tocEmpty: "بخشی ندارد",
      prev: "قبلی", next: "بعدی", copy: "کپی", copied: "کپی شد",
      loading: "در حال بارگذاری", retry: "تلاش دوباره",
      loadError: "بارگذاری این صفحه ناموفق بود. اتصال را بررسی کنید و دوباره تلاش کنید.",
      manifestError: "بارگذاری فهرست مستندات ناموفق بود.",
      missingTitle: "ترجمهٔ این صفحه هنوز آماده نیست",
      missingBody: "این صفحه هنوز به زبان انتخاب‌شده ترجمه نشده است. می‌توانید نسخهٔ فارسی آن را ببینید.",
      viewFa: "مشاهدهٔ نسخهٔ فارسی",
      titleSuffix: "مستندات Pingora Proxy Manager",
      menu: "منوی ناوبری", theme: "تغییر تم", nav: "ناوبری مستندات", pager: "صفحهٔ قبلی و بعدی"
    },
    en: {
      docs: "Docs", search: "Search", searchPh: "Search the docs…",
      searchHint: "Type to search", searchLoading: "Loading the search index…",
      searchNone: "No results found", toc: "On this page", tocEmpty: "No sections",
      prev: "Previous", next: "Next", copy: "Copy", copied: "Copied",
      loading: "Loading", retry: "Retry",
      loadError: "This page failed to load. Check your connection and try again.",
      manifestError: "The documentation index failed to load.",
      missingTitle: "This page is not translated yet",
      missingBody: "This page has not been translated into the selected language yet. You can read the Persian version instead.",
      viewFa: "View the Persian version",
      titleSuffix: "Pingora Proxy Manager Docs",
      menu: "Navigation menu", theme: "Toggle theme", nav: "Documentation navigation", pager: "Previous and next page"
    }
  };

  /* Extracted Cloudflare icons (web/src/assets/cf), currentColor. */
  var CF_ICONS = {"cloud": {"vb": "0 0 24 24", "inner": "<path\n        d=\"M6.5 19C4.01472 19 2 16.9853 2 14.5C2 12.1564 3.79151 10.2313 6.07974 10.0194C6.54781 7.17213 9.02024 5 12 5C14.9798 5 17.4522 7.17213 17.9203 10.0194C20.2085 10.2313 22 12.1564 22 14.5C22 16.9853 19.9853 19 17.5 19C13.1102 19 10.3433 19 6.5 19Z\"\n        stroke=\"currentColor\"\n        stroke-width=\"1.5\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}, "cloudflare": {"vb": "0 0 341 156", "inner": "<g >\n        <path\n          d=\"M275.125 68.25C311.507 68.25 341 97.9335 341 134.55C341 141.077 340.063 147.385 338.317 153.343C337.848 154.943 336.363 156 334.706 156H243.056C241.697 156 240.76 154.628 241.247 153.351L242.999 148.76C248.595 134.03 264.56 121.963 279.331 121.256L307.33 119.813C308.826 119.736 310 118.492 310 116.985C310 115.485 308.838 114.245 307.351 114.157L281.059 112.601C266.924 111.877 260.018 99.2932 263.82 86.179L268.195 71.0866C268.64 69.5514 269.971 68.4343 271.557 68.3476C272.738 68.2831 273.928 68.25 275.125 68.25Z\"\n          fill=\"#FF9910\"\n        />\n        <path\n          d=\"M184.062 0C222 0 253.868 26.1297 262.882 61.4824C263.26 62.967 263.142 64.5333 262.601 65.9662L255.383 85.0897C249.787 99.8196 235.406 112.593 219.134 112.593L93.7928 114.043C92.2801 114.061 91.063 115.3 91.0625 116.823C91.0625 118.344 92.2776 119.585 93.789 119.605L217.365 121.248C231.531 121.248 238.406 134.556 234.606 147.671L233.011 153.189C232.53 154.855 231.014 156 229.291 156H3.90889C1.98075 156 0.330745 154.574 0.17634 152.64C0.0594555 151.175 0 149.695 0 148.2C0 119.723 21.6617 96.3403 49.306 93.8266C48.7387 91.2419 48.4375 88.5564 48.4375 85.8C48.4375 65.3379 64.919 48.75 85.25 48.75C93.3413 48.75 100.822 51.3789 106.897 55.8321C117.716 23.3806 148.176 0 184.062 0Z\"\n          fill=\"#FF5F08\"\n        />\n      </g>\n      <g\n        fill=\"currentColor\"\n      >\n        <path d=\"M275.125 68.25C311.507 68.25 341 97.9335 341 134.55C341 141.077 340.063 147.385 338.317 153.343C337.848 154.943 336.363 156 334.706 156H243.056C241.697 156 240.76 154.628 241.247 153.351L242.999 148.76C248.595 134.03 264.56 121.963 279.331 121.256L307.33 119.813C308.826 119.736 310 118.492 310 116.985C310 115.485 308.838 114.245 307.351 114.157L281.059 112.601C266.924 111.877 260.018 99.2932 263.82 86.179L268.195 71.0866C268.64 69.5514 269.971 68.4343 271.557 68.3476C272.738 68.2831 273.928 68.25 275.125 68.25Z\" />\n        <path d=\"M184.062 0C222 0 253.868 26.1297 262.882 61.4824C263.26 62.967 263.142 64.5333 262.601 65.9662L255.383 85.0897C249.787 99.8196 235.406 112.593 219.134 112.593L93.7928 114.043C92.2801 114.061 91.063 115.3 91.0625 116.823C91.0625 118.344 92.2776 119.585 93.789 119.605L217.365 121.248C231.531 121.248 238.406 134.556 234.606 147.671L233.011 153.189C232.53 154.855 231.014 156 229.291 156H3.90889C1.98075 156 0.330745 154.574 0.17634 152.64C0.0594555 151.175 0 149.695 0 148.2C0 119.723 21.6617 96.3403 49.306 93.8266C48.7387 91.2419 48.4375 88.5564 48.4375 85.8C48.4375 65.3379 64.919 48.75 85.25 48.75C93.3413 48.75 100.822 51.3789 106.897 55.8321C117.716 23.3806 148.176 0 184.062 0Z\" />\n      </g>"}, "earth": {"vb": "0 0 24 24", "inner": "<path\n        fill=\"currentColor\"\n        d=\"M12 1.5A10.5 10.5 0 1 0 22.5 12 10.51 10.51 0 0 0 12 1.5m3.75 2.33c.794.365 1.53.845 2.187 1.424l-.31.746H15.75zm-5.716 16.947A8.983 8.983 0 0 1 6.087 5.232L7.099 6.75h2.506l-1.125 3H5.46l-1.037 3.11 1.926 2.89h3.75l1.073 1.61zM12 21c-.152 0-.301-.015-.452-.023l1.048-3.142a1.49 1.49 0 0 0-.175-1.306l-1.074-1.61a1.5 1.5 0 0 0-1.248-.669H7.15l-1.074-1.61.464-1.39H8.25v1.5h1.5v-2.114l2.202-5.873-1.404-.526-.38 1.013H7.9l-.605-.908a8.85 8.85 0 0 1 6.954-1.046V6a1.5 1.5 0 0 0 1.5 1.5h1.94a1.5 1.5 0 0 0 1.06-.44l.105-.105.212-.51A9 9 0 0 1 20.475 9h-3.526a1.495 1.495 0 0 0-1.479 1.249l-.447 2.58a1.49 1.49 0 0 0 .743 1.565l1.623 1.098 1.094 2.735A8.97 8.97 0 0 1 12 21m6.61-6.492-2.035-1.376-.075-.045.449-2.587h3.915a8.8 8.8 0 0 1-1.308 6.371z\"\n      />"}, "globe-pin": {"vb": "0 0 56 56", "inner": "<path\n        d=\"M35 5.73495C32.7903 5.04091 30.4388 4.66675 28 4.66675C15.1134 4.66675 4.66669 15.1134 4.66669 28.0001C4.66669 40.8867 15.1134 51.3334 28 51.3334C40.8867 51.3334 51.3334 40.8867 51.3334 28.0001C51.3334 23.9977 50.3256 20.2306 48.55 16.9388M39.6667 13.4167H39.6784M24.5001 51.0727L24.5004 45.9316C24.5004 45.6531 24.6 45.3838 24.7813 45.1724L30.5814 38.4054C31.0581 37.8492 30.9104 36.9966 30.2744 36.6332L23.6099 32.8248C23.4289 32.7213 23.2788 32.5712 23.1755 32.3901L18.8311 24.7769C18.605 24.3807 18.1687 24.1526 17.7143 24.193L4.81645 25.3418M49 14.0001C49 19.1547 44.3334 23.3334 39.6667 28.0001C35 23.3334 30.3334 19.1547 30.3334 14.0001C30.3334 8.84542 34.512 4.66675 39.6667 4.66675C44.8213 4.66675 49 8.84542 49 14.0001ZM40.25 13.4167C40.25 13.7389 39.9889 14.0001 39.6667 14.0001C39.3445 14.0001 39.0834 13.7389 39.0834 13.4167C39.0834 13.0946 39.3445 12.8334 39.6667 12.8334C39.9889 12.8334 40.25 13.0946 40.25 13.4167Z\"\n        stroke=\"currentColor\"\n        stroke-width=\"3.75\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}, "password-lock": {"vb": "0 0 24 24", "inner": "<path\n        d=\"M22 11V8.2C22 7.0799 22 6.51984 21.782 6.09202C21.5903 5.71569 21.2843 5.40973 20.908 5.21799C20.4802 5 19.9201 5 18.8 5H5.2C4.0799 5 3.51984 5 3.09202 5.21799C2.71569 5.40973 2.40973 5.71569 2.21799 6.09202C2 6.51984 2 7.0799 2 8.2V11.8C2 12.9201 2 13.4802 2.21799 13.908C2.40973 14.2843 2.71569 14.5903 3.09202 14.782C3.51984 15 4.0799 15 5.2 15H11M12 10H12.005M17 10H17.005M7 10H7.005M19.25 17V15.25C19.25 14.2835 18.4665 13.5 17.5 13.5C16.5335 13.5 15.75 14.2835 15.75 15.25V17M12.25 10C12.25 10.1381 12.1381 10.25 12 10.25C11.8619 10.25 11.75 10.1381 11.75 10C11.75 9.86193 11.8619 9.75 12 9.75C12.1381 9.75 12.25 9.86193 12.25 10ZM17.25 10C17.25 10.1381 17.1381 10.25 17 10.25C16.8619 10.25 16.75 10.1381 16.75 10C16.75 9.86193 16.8619 9.75 17 9.75C17.1381 9.75 17.25 9.86193 17.25 10ZM7.25 10C7.25 10.1381 7.13807 10.25 7 10.25C6.86193 10.25 6.75 10.1381 6.75 10C6.75 9.86193 6.86193 9.75 7 9.75C7.13807 9.75 7.25 9.86193 7.25 10ZM15.6 21H19.4C19.9601 21 20.2401 21 20.454 20.891C20.6422 20.7951 20.7951 20.6422 20.891 20.454C21 20.2401 21 19.9601 21 19.4V18.6C21 18.0399 21 17.7599 20.891 17.546C20.7951 17.3578 20.6422 17.2049 20.454 17.109C20.2401 17 19.9601 17 19.4 17H15.6C15.0399 17 14.7599 17 14.546 17.109C14.3578 17.2049 14.2049 17.3578 14.109 17.546C14 17.7599 14 18.0399 14 18.6V19.4C14 19.9601 14 20.2401 14.109 20.454C14.2049 20.6422 14.3578 20.7951 14.546 20.891C14.7599 21 15.0399 21 15.6 21Z\"\n        stroke=\"currentColor\"\n        stroke-width=\"1.5\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}, "product-access": {"vb": "0 0 16 16", "inner": "<path\n        d=\"M9.2 2.698a5.3 5.3 0 0 0-5.04 3.657l-.035.11H5.1l.022-.052a4.375 4.375 0 1 1 .308 3.835l-.05-.088H4.358l.06.123q.138.297.317.575A5.303 5.303 0 1 0 9.2 2.698\"\n        fill=\"currentColor\"\n      />\n      <path\n        d=\"M9.448 7.272 7.59 5.415l-.617.617 1.08 1.083H0l.52.872h8.63zm-.013 3.941-.618-.618 1.08-1.082H1.425l-.518-.875h10.088l.298.717z\"\n        fill=\"currentColor\"\n      />"}, "product-dns": {"vb": "0 0 24 24", "inner": "<path\n        d=\"M6.20472 10.5578C5.72578 8.76952 6.08709 6.80306 7.28865 5.28366M17.7952 10.5577C18.2742 8.76947 17.9129 6.80301 16.7113 5.28361M2.34183 11.5996C1.50387 8.47481 2.20543 5.02318 4.44651 2.4458M21.6547 11.5996C22.4926 8.47485 21.7911 5.02322 19.55 2.44584M12 14.9999V8.99992M5.49998 18.4999H9.49998M5.19998 21.9999H18.8C19.9201 21.9999 20.4801 21.9999 20.908 21.7819C21.2843 21.5902 21.5902 21.2842 21.782 20.9079C22 20.4801 22 19.92 22 18.7999V18.1999C22 17.0798 22 16.5198 21.782 16.0919C21.5902 15.7156 21.2843 15.4097 20.908 15.2179C20.4801 14.9999 19.9201 14.9999 18.8 14.9999H5.19998C4.07987 14.9999 3.51982 14.9999 3.092 15.2179C2.71567 15.4097 2.40971 15.7156 2.21796 16.0919C1.99998 16.5198 1.99998 17.0798 1.99998 18.1999V18.7999C1.99998 19.92 1.99998 20.4801 2.21796 20.9079C2.40971 21.2842 2.71567 21.5902 3.092 21.7819C3.51982 21.9999 4.07987 21.9999 5.19998 21.9999Z\"\n        stroke=\"currentColor\"\n        stroke-width=\"1.5\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}, "product-logs": {"vb": "0 0 48 48", "inner": "<path\n        d=\"M42 22.569h-6.082V18.06l-.435-1.054L23.535 4.97h-.005l-1.06-.44H7.53l-1.5 1.5v36l1.5 1.5h26.888l1.5-1.5v-4.461H42l1.5-1.5v-12zm-18.03-12.9 6.844 6.89H23.97zm8.948 30.861H9.03v-33h11.94v10.53l1.5 1.5h10.448v3.009H14.976l-1.5 1.5v12l1.5 1.5h17.942zm7.582-5.961H16.476v-9H40.5z\"\n        fill=\"currentColor\"\n      />\n      <path\n        d=\"M24.188 27.78h-3.203l-1.702 4.597h3.202zm6.75 0h-3.203l-1.702 4.597h3.202zm6.75 0h-3.203l-1.702 4.597h3.202z\"\n        fill=\"currentColor\"\n      />"}, "product-network": {"vb": "0 0 24 24", "inner": "<path\n        d=\"M10.5858 13.4142C9.80474 12.6332 9.80474 11.3668 10.5858 10.5858C11.3668 9.80474 12.6332 9.80474 13.4142 10.5858C14.1953 11.3668 14.1953 12.6332 13.4142 13.4142M7.75736 16.2426C5.41421 13.8995 5.41421 10.1005 7.75736 7.75736C10.1005 5.41421 13.8995 5.41421 16.2426 7.75736C18.5858 10.1005 18.5858 13.8995 16.2426 16.2426M4.92893 19.0711C1.02369 15.1658 1.02369 8.83418 4.92893 4.92893C8.83418 1.02369 15.1658 1.02369 19.0711 4.92893C22.9763 8.83418 22.9763 15.1658 19.0711 19.0711\"\n        stroke=\"currentColor\"\n        stroke-width=\"1.5\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}, "product-ssl": {"vb": "0 0 48 48", "inner": "<path d=\"M23.437 11.88H12.03v3h11.407z\" fill=\"currentColor\" />\n      <path\n        d=\"M43.5 24.383a9.11 9.11 0 0 0-7.5-8.955V7.32l-1.5-1.5H7.35l-1.5 1.5v32.955l1.5 1.5h19.5V43.5l2.602 1.02 4.898-5.295 4.897 5.295 2.625-1.02V29.543a9.05 9.05 0 0 0 1.628-5.16m-3 0a6.113 6.113 0 1 1-6.113-6.113 6.12 6.12 0 0 1 6.113 6.113M8.85 38.775V8.82H33v6.57A9.1 9.1 0 0 0 27.885 18h-15.81v3H25.92a9.1 9.1 0 0 0-.638 3H12.075v3H25.65c.272.91.684 1.774 1.222 2.558v9.217zM35.467 36l-1.095-1.185L33.277 36l-3.405 3.675v-7.38a9.04 9.04 0 0 0 9 0v7.372z\"\n        fill=\"currentColor\"\n      />"}, "transmission-lte": {"vb": "0 0 24 24", "inner": "<path\n        fill=\"currentColor\"\n        d=\"m7.927 22.5.7-1.5h6.744l.7 1.5h1.656l-4.978-10.667V8.25h-1.5v3.583L6.271 22.5zm4.072-8.727 1.272 2.727h-2.544zM10.026 18h3.946l.7 1.5H9.327zM8.086 7a5.25 5.25 0 0 1 7.826 0l-1.118 1a3.75 3.75 0 0 0-5.59 0z\"\n      />\n      <path\n        fill=\"currentColor\"\n        d=\"M5.398 4.8a8.25 8.25 0 0 1 13.2 0l-1.199.9a6.75 6.75 0 0 0-10.801 0z\"\n      />"}, "clock-refresh": {"vb": "0 0 56 56", "inner": "<path\n        d=\"M47.7243 30.0833C47.0761 36.1731 43.6256 41.8798 37.9159 45.1763C28.4298 50.6531 16.2999 47.4029 10.8231 37.9167L10.2398 36.9064M8.27443 25.9167C8.92263 19.827 12.3731 14.1203 18.0828 10.8238C27.5689 5.34698 39.6988 8.59717 45.1756 18.0833L45.7589 19.0937M8.15076 42.1539L9.85888 35.7791L16.2337 37.4873M39.7652 18.5127L46.14 20.2208L47.8481 13.846M27.9994 17.5V28L33.8328 31.5\"\n        stroke=\"currentColor\"\n        stroke-width=\"3.75\"\n        stroke-linecap=\"round\"\n        stroke-linejoin=\"round\"\n      />"}};
  /* Simple inline stroke icons for concepts with no CF glyph. */
  var LINE_ICONS = {
    download: '<path d="M12 4v11m0 0l-4-4m4 4l4-4M5 20h14"/>',
    play: '<path d="M8 5v14l11-7z"/>',
    gauge: '<path d="M4 14a8 8 0 1 1 16 0"/><path d="M12 14l4-4"/><path d="M3 18h18"/>',
    route: '<circle cx="6" cy="19" r="2.5"/><circle cx="18" cy="5" r="2.5"/><path d="M8.5 19H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h.5"/>',
    redirect: '<path d="M4 7h11a4 4 0 0 1 0 8H8"/><path d="M11 11l-3 4 3 4"/>',
    ban: '<circle cx="12" cy="12" r="8.5"/><path d="M6 6l12 12"/>',
    users: '<circle cx="9" cy="8" r="3.5"/><path d="M3.5 20c.6-3.2 2.8-5 5.5-5s4.9 1.8 5.5 5"/><path d="M16 5.2a3.5 3.5 0 0 1 0 5.9M18.6 15.4c1.1.9 1.7 2.4 1.9 4.6"/>',
    gear: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/>',
    terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7 9l3 3-3 3M12.5 15.5H17"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
    braces: '<path d="M8 4c-2 0-3 1-3 3v3c0 1-.5 2-2 2 1.5 0 2 1 2 2v3c0 2 1 3 3 3M16 4c2 0 3 1 3 3v3c0 1 .5 2 2 2-1.5 0-2 1-2 2v3c0 2-1 3-3 3"/>',
    server: '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    shield: '<path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
    checklist: '<path d="M9 6h11M9 12h11M9 18h11"/><path d="M4 5l1 1 2-2M4 11l1 1 2-2M4 17l1 1 2-2"/>',
    bot: '<rect x="4" y="8" width="16" height="11" rx="2"/><path d="M12 8V4M8 4h8"/><circle cx="9" cy="13" r=".5"/><circle cx="15" cy="13" r=".5"/><path d="M9.5 16.5h5"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.3 3.8 5.2 3.8 8.5s-1.3 6.2-3.8 8.5c-2.5-2.3-3.8-5.2-3.8-8.5S9.5 5.8 12 3.5z"/>',
    'eye-off': '<path d="M4 4l16 16"/><path d="M9.9 5.2A9.5 9.5 0 0 1 12 5c5 0 8.5 4.5 9.5 7a13.6 13.6 0 0 1-3 3.7M6 7.5A13.3 13.3 0 0 0 2.5 12c1 2.5 4.5 7 9.5 7 1.2 0 2.3-.3 3.3-.7"/>',
    info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 8h.01"/>',
    warn: '<path d="M12 4L2.8 20h18.4z"/><path d="M12 10v4.5M12 17.3h.01"/>',
    danger: '<circle cx="12" cy="12" r="8.5"/><path d="M9 9l6 6M15 9l-6 6"/>',
    check: '<circle cx="12" cy="12" r="8.5"/><path d="M8.5 12.5l2.5 2.5 4.5-5.5"/>',
    arrowPrev: '<path d="M15 5l-7 7 7 7"/>',
    arrowNext: '<path d="M9 5l7 7-7 7"/>'
  };
  function icon(name, size) {
    size = size || 16;
    var span = document.createElement("span");
    span.className = "ic";
    span.setAttribute("aria-hidden", "true");
    if (CF_ICONS[name]) {
      span.innerHTML = '<svg width="' + size + '" height="' + size + '" viewBox="' +
        CF_ICONS[name].vb + '" fill="none">' + CF_ICONS[name].inner + "</svg>";
    } else if (LINE_ICONS[name]) {
      span.innerHTML = '<svg width="' + size + '" height="' + size + '" viewBox="0 0 24 24" fill="none" ' +
        'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
        LINE_ICONS[name] + "</svg>";
    }
    return span;
  }

  var contentEl = document.getElementById("content");
  var tocEl = document.getElementById("toc");
  var pagerEl = document.getElementById("pager");
  var navEl = document.getElementById("nav");
  var overlay = document.getElementById("search-overlay");
  var searchInput = document.getElementById("search-input");
  var searchResults = document.getElementById("search-results");

  var lang = document.documentElement.getAttribute("lang") === "en" ? "en" : "fa";
  var order = [], bySlug = {};
  var cache = {};            // lang + ":" + slug -> html
  var manifests = {};        // lang -> manifest
  var searchIndex = {};      // lang -> entries
  var searchLoaded = {};
  var currentSlug = null;
  var tocObserver = null;

  function t(k) { return STR[lang][k]; }

  /* ---------- theme ---------- */
  var themeBtn = document.getElementById("theme-toggle");
  function currentTheme() { return document.documentElement.getAttribute("data-theme") || "light"; }
  function paintThemeBtn() {
    var dark = currentTheme() === "dark";
    document.getElementById("icon-sun").style.display = dark ? "block" : "none";
    document.getElementById("icon-moon").style.display = dark ? "none" : "block";
  }
  themeBtn.addEventListener("click", function () {
    var next = currentTheme() === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("ppm-docs-theme", next); } catch (e) {}
    paintThemeBtn();
    bgRedraw();
  });
  paintThemeBtn();

  /* ---------- language ---------- */
  var langBtn = document.getElementById("lang-toggle");
  var langMenu = document.getElementById("lang-menu");
  function applyShellStrings() {
    document.getElementById("brand-label").textContent = t("docs");
    document.getElementById("search-btn-label").textContent = t("search");
    document.getElementById("search-open").setAttribute("aria-label", t("search"));
    searchInput.placeholder = t("searchPh");
    document.getElementById("menu-toggle").setAttribute("aria-label", t("menu"));
    themeBtn.setAttribute("aria-label", t("theme"));
    document.querySelector(".sidebar").setAttribute("aria-label", t("nav"));
    pagerEl.setAttribute("aria-label", t("pager"));
    tocEl.setAttribute("aria-label", t("toc"));
    document.getElementById("lang-flag").src =
      lang === "fa" ? "assets/flags/ir.svg" : "assets/flags/us.svg";
    langMenu.querySelectorAll(".lang-item").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-lang") === lang);
    });
  }
  langBtn.addEventListener("click", function (ev) {
    ev.stopPropagation();
    var open = langMenu.classList.toggle("open");
    langBtn.setAttribute("aria-expanded", open ? "true" : "false");
  });
  document.addEventListener("click", function (ev) {
    if (!langMenu.contains(ev.target)) {
      langMenu.classList.remove("open");
      langBtn.setAttribute("aria-expanded", "false");
    }
  });
  langMenu.querySelectorAll(".lang-item").forEach(function (b) {
    b.addEventListener("click", function () {
      langMenu.classList.remove("open");
      setLang(b.getAttribute("data-lang"));
    });
  });
  function setLang(next) {
    if (next === lang) return;
    lang = next;
    try { localStorage.setItem("ppm-docs-lang", lang); } catch (e) {}
    var d = document.documentElement;
    d.setAttribute("lang", lang);
    d.setAttribute("dir", lang === "fa" ? "rtl" : "ltr");
    currentSlug = null;
    applyShellStrings();
    loadManifest().then(function () { route(true); });
  }

  /* ---------- mobile drawer ---------- */
  document.getElementById("menu-toggle").addEventListener("click", function () {
    document.body.classList.toggle("nav-open");
  });
  document.getElementById("scrim").addEventListener("click", function () {
    document.body.classList.remove("nav-open");
  });

  /* ---------- manifest / nav ---------- */
  function loadManifest() {
    if (manifests[lang]) { renderNav(manifests[lang]); return Promise.resolve(); }
    var file = lang === "en" ? "manifest.en.json" : "manifest.json";
    return fetch(file)
      .then(function (r) { if (!r.ok) throw new Error("http " + r.status); return r.json(); })
      .then(function (m) { manifests[lang] = m; renderNav(m); })
      .catch(function () {
        contentEl.innerHTML = "";
        var box = document.createElement("div");
        box.className = "load-error";
        var p = document.createElement("p");
        p.textContent = t("manifestError");
        box.appendChild(p);
        contentEl.appendChild(box);
      });
  }
  function renderNav(manifest) {
    navEl.innerHTML = "";
    order = []; bySlug = {};
    manifest.sections.forEach(function (sec) {
      var wrap = document.createElement("div");
      wrap.className = "nav-section";
      var h = document.createElement("div");
      h.className = "nav-section-title";
      if (sec.icon) h.appendChild(icon(sec.icon, 14));
      var hs = document.createElement("span");
      hs.textContent = sec.title;
      h.appendChild(hs);
      wrap.appendChild(h);
      sec.pages.forEach(function (pg) {
        var item = { slug: pg.slug, title: pg.title, section: sec.title, icon: pg.icon };
        order.push(item);
        bySlug[pg.slug] = item;
        var a = document.createElement("a");
        a.className = "nav-link";
        a.href = "#/" + pg.slug;
        a.setAttribute("data-slug", pg.slug);
        if (pg.icon) a.appendChild(icon(pg.icon, 16));
        var s = document.createElement("span");
        s.textContent = pg.title;
        a.appendChild(s);
        a.addEventListener("click", function () {
          document.body.classList.remove("nav-open");
        });
        wrap.appendChild(a);
      });
      navEl.appendChild(wrap);
    });
  }
  function markActive(slug) {
    navEl.querySelectorAll(".nav-link").forEach(function (a) {
      a.classList.toggle("active", a.getAttribute("data-slug") === slug);
    });
  }

  /* ---------- TOC ---------- */
  function buildToc() {
    if (tocObserver) { tocObserver.disconnect(); tocObserver = null; }
    tocEl.innerHTML = "";
    var title = document.createElement("div");
    title.className = "toc-title";
    title.textContent = t("toc");
    tocEl.appendChild(title);
    var heads = contentEl.querySelectorAll("h2, h3");
    if (!heads.length) {
      var empty = document.createElement("div");
      empty.className = "toc-empty";
      empty.textContent = t("tocEmpty");
      tocEl.appendChild(empty);
      return;
    }
    var links = [];
    heads.forEach(function (hd, i) {
      if (!hd.id) hd.id = "sec-" + i;
      var a = document.createElement("a");
      a.className = "toc-link" + (hd.tagName === "H3" ? " lvl3" : "");
      a.href = "#/" + currentSlug;
      a.textContent = hd.textContent;
      a.setAttribute("data-target", hd.id);
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var target = document.getElementById(hd.id);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        history.replaceState(null, "", "#/" + currentSlug);
      });
      tocEl.appendChild(a);
      links.push(a);
    });
    if ("IntersectionObserver" in window) {
      tocObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (!en.isIntersecting) return;
          links.forEach(function (a) {
            a.classList.toggle("active", a.getAttribute("data-target") === en.target.id);
          });
        });
      }, { rootMargin: "-72px 0px -70% 0px" });
      heads.forEach(function (hd) { tocObserver.observe(hd); });
    }
  }

  /* ---------- pager ---------- */
  function renderPager(slug) {
    pagerEl.innerHTML = "";
    var idx = -1;
    order.forEach(function (it, i) { if (it.slug === slug) idx = i; });
    if (idx < 0) return;
    function cell(item, dirLabel, cls, arrow) {
      if (!item) {
        var s = document.createElement("span");
        s.className = "spacer";
        return s;
      }
      var a = document.createElement("a");
      a.href = "#/" + item.slug;
      if (cls) a.className = cls;
      var d = document.createElement("span");
      d.className = "dir";
      d.appendChild(icon(arrow, 14));
      var ds = document.createElement("span");
      ds.textContent = dirLabel;
      d.appendChild(ds);
      var tt = document.createElement("span");
      tt.className = "ttl";
      tt.textContent = item.title;
      a.appendChild(d);
      a.appendChild(tt);
      return a;
    }
    pagerEl.appendChild(cell(order[idx - 1], t("prev"), "prev", "arrowPrev"));
    pagerEl.appendChild(cell(order[idx + 1], t("next"), "next", "arrowNext"));
  }

  /* ---------- fragment decoration: icons + copy buttons ---------- */
  function decorate(slug) {
    var page = bySlug[slug];
    var h1 = contentEl.querySelector("h1");
    if (h1 && page && page.icon && !h1.querySelector(".ic")) {
      h1.insertBefore(icon(page.icon, 20), h1.firstChild);
    }
    contentEl.querySelectorAll(".callout").forEach(function (c) {
      if (c.querySelector(":scope > .ic")) return;
      var kind = "info";
      if (c.classList.contains("callout-warn")) kind = "warn";
      else if (c.classList.contains("callout-danger")) kind = "danger";
      else if (c.classList.contains("callout-success")) kind = "check";
      var body = document.createElement("div");
      body.className = "callout-body";
      while (c.firstChild) body.appendChild(c.firstChild);
      c.appendChild(icon(kind, 18));
      c.appendChild(body);
    });
    contentEl.querySelectorAll("pre").forEach(function (pre) {
      if (pre.querySelector(".copy-btn")) return;
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-btn";
      btn.textContent = t("copy");
      btn.addEventListener("click", function () {
        var code = pre.querySelector("code");
        var text = code ? code.textContent : pre.textContent;
        function done() {
          btn.textContent = t("copied");
          setTimeout(function () { btn.textContent = t("copy"); }, 1500);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, done);
        } else { done(); }
      });
      pre.appendChild(btn);
    });
  }

  /* ---------- router ---------- */
  function showLoading() {
    contentEl.innerHTML = '<div class="loading"><div class="spinner" role="status" aria-label="' +
      t("loading") + '"></div></div>';
    pagerEl.innerHTML = "";
    tocEl.innerHTML = "";
  }
  function showError(slug, missing) {
    contentEl.innerHTML = "";
    var box = document.createElement("div");
    box.className = missing ? "missing-lang" : "load-error";
    var h = document.createElement("h1");
    h.textContent = missing ? t("missingTitle") : (bySlug[slug] ? bySlug[slug].title : slug);
    var p = document.createElement("p");
    p.textContent = missing ? t("missingBody") : t("loadError");
    box.appendChild(h);
    box.appendChild(p);
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "hbtn";
    btn.textContent = missing ? t("viewFa") : t("retry");
    btn.addEventListener("click", function () {
      if (missing) { setLang("fa"); }
      else { delete cache[lang + ":" + slug]; route(true); }
    });
    box.appendChild(btn);
    contentEl.appendChild(box);
    markActive(slug);
    renderPager(slug);
    tocEl.innerHTML = "";
  }
  function render(slug, html) {
    currentSlug = slug;
    contentEl.innerHTML = html;
    var page = bySlug[slug];
    document.title = (page ? page.title : slug) + " — " + t("titleSuffix");
    markActive(slug);
    decorate(slug);
    buildToc();
    renderPager(slug);
    window.scrollTo(0, 0);
  }
  function route(force) {
    var slug = (location.hash || "").replace(/^#\//, "").replace(/\/$/, "") || "index";
    if (!bySlug[slug]) slug = "index";
    var key = lang + ":" + slug;
    if (!force && slug === currentSlug && cache[key]) return;
    if (cache[key]) { render(slug, cache[key]); return; }
    showLoading();
    var path = lang === "en" ? "pages/en/" + slug + ".html" : "pages/" + slug + ".html";
    fetch(path)
      .then(function (r) {
        if (r.status === 404) { var e = new Error("missing"); e.missing = true; throw e; }
        if (!r.ok) throw new Error("http " + r.status);
        return r.text();
      })
      .then(function (html) { cache[key] = html; render(slug, html); })
      .catch(function (e) { currentSlug = slug; showError(slug, !!(e && e.missing)); });
  }
  window.addEventListener("hashchange", function () { route(false); });

  /* ---------- search ---------- */
  function openSearch() {
    overlay.classList.add("open");
    searchInput.value = "";
    searchResults.innerHTML = '<div class="search-empty">' + t("searchHint") + "</div>";
    setTimeout(function () { searchInput.focus(); }, 0);
    if (!searchLoaded[lang]) {
      searchLoaded[lang] = true;
      var file = lang === "en" ? "assets/search.en.json" : "assets/search.json";
      fetch(file)
        .then(function (r) { return r.json(); })
        .then(function (data) { searchIndex[lang] = data; runSearch(); })
        .catch(function () { searchIndex[lang] = []; });
    }
  }
  function closeSearch() { overlay.classList.remove("open"); }
  function norm(s) { return (s || "").toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک"); }
  function runSearch() {
    var q = norm(searchInput.value.trim());
    if (!q) {
      searchResults.innerHTML = '<div class="search-empty">' + t("searchHint") + "</div>";
      return;
    }
    var idx = searchIndex[lang];
    if (!idx) {
      searchResults.innerHTML = '<div class="search-empty">' + t("searchLoading") + "</div>";
      return;
    }
    var words = q.split(/\s+/);
    var hits = idx.filter(function (it) {
      var hay = norm(it.title + " " + (it.section || "") + " " + it.text);
      return words.every(function (w) { return hay.indexOf(w) !== -1; });
    }).slice(0, 12);
    searchResults.innerHTML = "";
    if (!hits.length) {
      searchResults.innerHTML = '<div class="search-empty">' + t("searchNone") + "</div>";
      return;
    }
    hits.forEach(function (it, i) {
      var a = document.createElement("a");
      a.className = "search-item" + (i === 0 ? " sel" : "");
      a.href = "#/" + it.slug;
      var head = document.createElement("div");
      var tt = document.createElement("span");
      tt.className = "s-title";
      tt.textContent = it.title;
      var s = document.createElement("span");
      s.className = "s-sec";
      s.textContent = it.section || "";
      head.appendChild(tt);
      head.appendChild(s);
      var txt = document.createElement("div");
      txt.className = "s-text";
      txt.textContent = it.text || "";
      a.appendChild(head);
      a.appendChild(txt);
      a.addEventListener("click", closeSearch);
      searchResults.appendChild(a);
    });
  }
  searchInput.addEventListener("input", runSearch);
  searchInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      var first = searchResults.querySelector(".search-item");
      if (first) { closeSearch(); location.hash = first.getAttribute("href"); }
    }
  });
  overlay.addEventListener("click", function (ev) { if (ev.target === overlay) closeSearch(); });
  document.getElementById("search-open").addEventListener("click", openSearch);
  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && (ev.key === "k" || ev.key === "K")) {
      ev.preventDefault();
      overlay.classList.contains("open") ? closeSearch() : openSearch();
      return;
    }
    if (ev.key === "Escape") {
      closeSearch();
      langMenu.classList.remove("open");
      document.body.classList.remove("nav-open");
      return;
    }
    var tag = (document.activeElement && document.activeElement.tagName) || "";
    if (ev.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
      ev.preventDefault();
      openSearch();
    }
  });

  /* ---------- glyph-field background ----------
     Port of the panel's AppBackground (AsciiCloud shape=false):
     11x14 mono glyph grid, ink #FF500A, resting alpha light 0.09 /
     dark 0.055, pointer ripples brighten + cycle glyphs, idle-stop
     RAF, reduced-motion static frame, hidden-tab pause. */
  var bgCanvas = document.getElementById("bg-field");
  var bgCtx = bgCanvas.getContext("2d");
  var GLYPHS = ["/", ">", "<", "|", "_", ":", ".", "0", "1", "{", "}", " "];
  var CELL_W = 11, CELL_H = 14, INK = "#FF500A";
  var bgCells = [], bgRipples = [], bgLast = null;
  var bgW = 0, bgH = 0, bgRaf = 0, bgRunning = false;
  var bgReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function bgAlpha() { return currentTheme() === "dark" ? 0.055 : 0.09; }
  function bgBuild() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    bgW = window.innerWidth; bgH = window.innerHeight;
    bgCanvas.width = Math.max(1, Math.round(bgW * dpr));
    bgCanvas.height = Math.max(1, Math.round(bgH * dpr));
    bgCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    bgCells = [];
    var cols = Math.ceil(bgW / CELL_W), rows = Math.ceil(bgH / CELL_H);
    for (var r = 0; r < rows; r++) {
      for (var c = 0; c < cols; c++) {
        bgCells.push({
          x: c * CELL_W + CELL_W / 2, y: r * CELL_H + CELL_H / 2,
          glyph: (Math.random() * GLYPHS.length) | 0
        });
      }
    }
  }
  function bgInfluence(x, y) {
    var m = 0;
    for (var i = 0; i < bgRipples.length; i++) {
      var p = bgRipples[i];
      var dx = x - p.x, dy = y - p.y;
      if (dx > 110 || dx < -110 || dy > 110 || dy < -110) continue;
      var d = Math.sqrt(dx * dx + dy * dy);
      if (d >= 110) continue;
      var a = p.age / 80;
      var v = Math.pow(1 - d / 110, 1 + a * 5) * (1 - a * a);
      if (v > m) m = v;
    }
    return m;
  }
  function bgDraw() {
    bgCtx.clearRect(0, 0, bgW, bgH);
    bgCtx.font = '10px "Geist Mono", ui-monospace, monospace';
    bgCtx.textAlign = "center";
    bgCtx.textBaseline = "middle";
    bgCtx.fillStyle = INK;
    var base = bgAlpha();
    for (var i = 0; i < bgCells.length; i++) {
      var cell = bgCells[i];
      var inf = bgRipples.length ? bgInfluence(cell.x, cell.y) : 0;
      var ch = GLYPHS[cell.glyph];
      if (inf > 0.25) ch = GLYPHS[(Math.random() * GLYPHS.length) | 0];
      else if (Math.random() < 0.005) {
        cell.glyph = (Math.random() * GLYPHS.length) | 0;
        ch = GLYPHS[cell.glyph];
      }
      if (ch === " ") continue;
      bgCtx.globalAlpha = base + (0.92 - base) * inf;
      bgCtx.fillText(ch, cell.x, cell.y);
    }
    bgCtx.globalAlpha = 1;
  }
  function bgLoop() {
    for (var i = 0; i < bgRipples.length; i++) bgRipples[i].age++;
    bgRipples = bgRipples.filter(function (p) { return p.age <= 80; });
    bgDraw();
    if (bgRipples.length && !document.hidden) {
      bgRaf = requestAnimationFrame(bgLoop);
    } else { bgRunning = false; }
  }
  function bgKick() {
    if (bgReduced || bgRunning || document.hidden) return;
    bgRunning = true;
    bgRaf = requestAnimationFrame(bgLoop);
  }
  function bgRedraw() { bgDraw(); }
  bgBuild();
  bgDraw();
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(function () { bgDraw(); });
  }
  var bgResizeT = null;
  window.addEventListener("resize", function () {
    clearTimeout(bgResizeT);
    bgResizeT = setTimeout(function () { bgBuild(); bgDraw(); }, 150);
  });
  if (!bgReduced) {
    window.addEventListener("pointermove", function (e) {
      var x = e.clientX, y = e.clientY;
      if (!bgLast || (x - bgLast.x) * (x - bgLast.x) + (y - bgLast.y) * (y - bgLast.y) > 36) {
        bgRipples.push({ x: x, y: y, age: 0 });
        if (bgRipples.length > 60) bgRipples.splice(0, bgRipples.length - 60);
        bgLast = { x: x, y: y };
      }
      bgKick();
    });
    window.addEventListener("pointerout", function (e) {
      if (!e.relatedTarget) bgLast = null;
    });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        cancelAnimationFrame(bgRaf);
        bgRunning = false;
        bgRipples = [];
        bgDraw();
      }
    });
  }

  /* ---------- boot ---------- */
  applyShellStrings();
  loadManifest().then(function () { route(true); });
})();
