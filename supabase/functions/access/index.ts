// WARLINK access service. The only holder of the signing key.
// It checks the caller's session itself, so that GET can publish the public key.
import { createClient } from "npm:@supabase/supabase-js@2.49.4";

const url = Deno.env.get("SUPABASE_URL")!;
const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const TTL = 1800; // seconds a network pass is valid; the app renews it by itself
const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization, apikey, content-type, x-client-info", "access-control-allow-methods": "GET, POST, OPTIONS" };
const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...cors, "content-type": "application/json" } });
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const b64url = (b: Uint8Array) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const from64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function config(key: string, value?: string): Promise<string | null> {
  const { data, error } = await admin.rpc("server_config", { p_key: key, p_value: value ?? null });
  if (error) throw error;
  return data;
}
let cached: { key: CryptoKey; pub: string } | undefined;
// Made here on first use and kept in a table that no user role can read.
async function signer() {
  if (cached) return cached;
  let raw = await config("signing_key");
  if (!raw) {
    const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
    const made = JSON.stringify({ priv: b64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))), pub: b64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))) });
    raw = await config("signing_key", made); // the first writer wins
  }
  const k = JSON.parse(raw!);
  return cached = { key: await crypto.subtle.importKey("pkcs8", from64(k.priv), "Ed25519", false, ["sign"]), pub: k.pub };
}
async function sign(o: unknown) {
  const body = b64url(new TextEncoder().encode(JSON.stringify(o)));
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", (await signer()).key, new TextEncoder().encode(body)));
  return `${body}.${b64url(sig)}`;
}
// Tells the coordination server to cut a member off now. Without it, access ends when the pass runs out.
async function kick(net: string, who: { uid?: string; dev?: string }) {
  const server = await config("server_url");
  if (!server) return false;
  try {
    const r = await fetch(server.replace(/^ws/, "http").replace(/\/ws$/, "") + "/admin/kick", { method: "POST", body: await sign({ act: "kick", net, ...who, iat: Math.floor(Date.now() / 1000) }), signal: AbortSignal.timeout(4000) });
    return r.ok;
  } catch { return false; }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  try {
    if (req.method === "GET") return reply({ public_key: (await signer()).pub, server_ready: !!(await config("server_url")) });
    const auth = req.headers.get("authorization") ?? "";
    const { data: { user } } = await admin.auth.getUser(auth.replace(/^Bearer /i, ""));
    if (!user) return reply({ error: "Sign in first" }, 401);
    const as = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { authorization: auth } }, auth: { persistSession: false } });
    const q = await req.json();
    if (q.action === "access") {
      const { data, error } = await admin.rpc("issue_access", { p_user: user.id, p_code: String(q.code ?? ""), p_device: q.device_id });
      if (error) throw error;
      if (data.denied) return reply({ denied: data.denied }, 403);
      const server = await config("server_url");
      if (!server) return reply({ error: "The WARLINK connection server is not set up yet." }, 503);
      const { network_id, network_name, ...claims } = data; const iat = Math.floor(Date.now() / 1000);
      return reply({ ticket: await sign({ v: 1, ...claims, iat, exp: iat + TTL }), server, verify_key: (await signer()).pub, network_id, network_name });
    }
    if (q.action === "remove_member" || q.action === "delete_network") {
      const { data: n } = await admin.from("networks").select("code").eq("id", q.network_id).maybeSingle();
      const { error } = q.action === "delete_network" ? await as.rpc("delete_network", { p_network: q.network_id }) : await as.rpc("remove_member", { p_network: q.network_id, p_user: q.user_id });
      if (error) return reply({ error: error.message }, 400);
      return reply({ ok: true, cut_off_now: n ? await kick(n.code, q.action === "delete_network" ? {} : { uid: q.user_id }) : false });
    }
    if (q.action === "revoke_device") {
      const { data: s } = await admin.from("device_sessions").select("networks!inner(code)").eq("device_id", q.device_id);
      const { error } = await as.rpc("revoke_device", { p_device: q.device_id });
      if (error) return reply({ error: error.message }, 400);
      const done = await Promise.all((s ?? []).map((x: any) => kick(x.networks.code, { dev: q.device_id })));
      return reply({ ok: true, cut_off_now: done.every(Boolean) });
    }
    return reply({ error: "Unknown action" }, 400);
  } catch (e) {
    console.error(e);
    return reply({ error: "Something went wrong. Try again." }, 500);
  }
});
