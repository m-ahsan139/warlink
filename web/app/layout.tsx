import type { Metadata, Viewport } from "next";
import "@fontsource-variable/saira/wdth.css";
import "./globals.css";
export const metadata: Metadata = { metadataBase: new URL(process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : "http://localhost:3000"), title: { default: "WARLINK, private gaming network", template: "%s | WARLINK" }, description: "Put your friends' PCs on one private, encrypted network and play LAN games together from anywhere.", openGraph: { title: "WARLINK", description: "Your squad. Your network. Your battle." } };
export const viewport: Viewport = { themeColor: "#0d0e0a" };
export default function Root({ children }: { children: React.ReactNode }) { return <html lang="en"><body className="flex flex-col">{children}</body></html>; }
