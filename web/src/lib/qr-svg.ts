/**
 * QR SVG from the API as an <img> data URI. Rendering it through an
 * image (instead of dangerouslySetInnerHTML) keeps any markup/script
 * inside the SVG inert — images cannot execute script in page context.
 */
export function qrSvgDataUri(svg: string): string {
	return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}
