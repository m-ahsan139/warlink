import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";
import { API_KEY, API_URL } from "@/lib/supabase";
// Keeps the session fresh and sends signed-out visitors to the login page.
export async function proxy(req: NextRequest) {
  let res = NextResponse.next({ request: req });
  const s = createServerClient(API_URL, API_KEY, { cookies: { getAll: () => req.cookies.getAll(), setAll: (list) => { list.forEach(({ name, value }) => req.cookies.set(name, value)); res = NextResponse.next({ request: req }); list.forEach(({ name, value, options }) => res.cookies.set(name, value, options)); } } });
  const { data } = await s.auth.getClaims();
  if (!data?.claims) { const to = req.nextUrl.clone(); to.pathname = "/login"; to.search = `?next=${encodeURIComponent(req.nextUrl.pathname + req.nextUrl.search)}`; return NextResponse.redirect(to); }
  return res;
}
export const config = { matcher: ["/dashboard/:path*", "/network/:path*", "/join/:path*", "/account/:path*"] };
