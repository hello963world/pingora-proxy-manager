import { useMemo, type CSSProperties } from "react";
import bellRinging from "../assets/cf/bell-ringing.svg?raw";
import clockRefresh from "../assets/cf/clock-refresh.svg?raw";
import cloud from "../assets/cf/cloud.svg?raw";
import cloudflare from "../assets/cf/cloudflare.svg?raw";
import earth from "../assets/cf/earth.svg?raw";
import globePin from "../assets/cf/globe-pin.svg?raw";
import passwordLock from "../assets/cf/password-lock.svg?raw";
import productAccess from "../assets/cf/product-access.svg?raw";
import productCache from "../assets/cf/product-cache.svg?raw";
import productDns from "../assets/cf/product-dns.svg?raw";
import productLogs from "../assets/cf/product-logs.svg?raw";
import productNetwork from "../assets/cf/product-network.svg?raw";
import productSpeed from "../assets/cf/product-speed.svg?raw";
import productSsl from "../assets/cf/product-ssl.svg?raw";
import productWaf from "../assets/cf/product-waf.svg?raw";
import transmissionLte from "../assets/cf/transmission-lte.svg?raw";

const ICONS = {
	"bell-ringing": bellRinging,
	"clock-refresh": clockRefresh,
	cloud,
	cloudflare,
	earth,
	"globe-pin": globePin,
	"password-lock": passwordLock,
	"product-access": productAccess,
	"product-cache": productCache,
	"product-dns": productDns,
	"product-logs": productLogs,
	"product-network": productNetwork,
	"product-speed": productSpeed,
	"product-ssl": productSsl,
	"product-waf": productWaf,
	"transmission-lte": transmissionLte,
} as const;

export type CfIconName = keyof typeof ICONS;

export interface CfIconProps {
	name: CfIconName;
	/** Square size in px; width/height below win when supplied. */
	size?: number;
	width?: number | string;
	height?: number | string;
	className?: string;
	style?: CSSProperties;
	"aria-label"?: string;
}

/**
 * Cloudflare's own extracted glyphs, inlined from the standalone SVGs
 * in src/assets/cf. Most of the source files draw with currentColor, so
 * the panel's existing icon color classes (`text-icon`, muted and
 * semantic colors) work exactly as they do for Tabler icons. The
 * wrapper owns the layout box; the SVG itself is stretched to fill it,
 * which also handles the wide Cloudflare brand mark without changing
 * its aspect ratio (the SVG keeps its own preserveAspectRatio).
 */
export function CfIcon({ name, size = 18, width, height, className = "", style, ...rest }: CfIconProps) {
	const ariaLabel = rest["aria-label"];
	const html = useMemo(() => {
		const raw = ICONS[name];
		return raw.replace(/<svg\b([^>]*)>/, (_match, attrs: string) => {
			const kept = attrs
				.replace(/\s(?:width|height|class|style)="[^"]*"/g, "")
				.replace(/\s(?:width|height|class|style)='[^']*'/g, "");
			return `<svg${kept} width="100%" height="100%" style="display:block" aria-hidden="true" focusable="false">`;
		});
	}, [name]);

	return (
		<span
			data-cf-icon={name}
			role={ariaLabel ? "img" : undefined}
			aria-label={ariaLabel}
			aria-hidden={ariaLabel ? undefined : true}
			className={`inline-flex shrink-0 items-center justify-center ${className}`}
			style={{ width: width ?? size, height: height ?? size, ...style }}
			dangerouslySetInnerHTML={{ __html: html }}
		/>
	);
}
