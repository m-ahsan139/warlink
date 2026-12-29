import type { NextConfig } from "next";
import path from "node:path";
const api = process.env.NEXT_PUBLIC_SUPABASE_URL ?? "https://bnnxzdwfixzzcmrgzhwq.supabase.co";
const csp = ["default-src 'self'", `script-src 'self' 'unsafe-inline'${process.env.NODE_ENV === "development" ? " 'unsafe-eval'" : ""}`, "style-src 'self' 'unsafe-inline'", "img-src 'self' data:", "font-src 'self' data:", `connect-src 'self' ${api} ${api.replace(/^http/, "ws")}`, "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'"].join("; ");
export default {
  turbopack: { root: path.resolve(".") },
  headers: async () => [{ source: "/(.*)", headers: [{ key: "Content-Security-Policy", value: csp }, { key: "X-Content-Type-Options", value: "nosniff" }, { key: "Referrer-Policy", value: "same-origin" }, { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" }] }],
} satisfies NextConfig;
