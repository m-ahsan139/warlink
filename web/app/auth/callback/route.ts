import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { API_KEY, API_URL } from "@/lib/supabase";
// Links in confirmation and password emails land here.
export async function GET(req: Request) {
  const u = new URL(req.url), code = u.searchParams.get("code"), next = u.searchParams.get("next") ?? "/dashboard", jar = await cookies();
  if (code) { const s = createServerClient(API_URL, API_KEY, { cookies: { getAll: () => jar.getAll(), setAll: (l) => l.forEach(({ name, value, options }) => jar.set(name, value, options)) } }); const { error } = await s.auth.exchangeCodeForSession(code); if (!error) return NextResponse.redirect(new URL(/^\/(?![/\\])/.test(next) ? next : "/dashboard", u.origin)); }
  return NextResponse.redirect(new URL("/login?problem=link", u.origin));
}
