import { createBrowserClient } from "@supabase/ssr";
// Public values. What each person may read or change is decided by the database.
export const API_URL = process.env.NEXT_PUBLIC_SUPABASE_URL ?? "https://bnnxzdwfixzzcmrgzhwq.supabase.co";
export const API_KEY = process.env.NEXT_PUBLIC_SUPABASE_KEY ?? "sb_publishable_kU1o_d6iZ4DshjloxPhQZw_MfFqb6ul";
export const db = () => createBrowserClient(API_URL, API_KEY);

const FRIENDLY: [RegExp, string][] = [[/invalid login/i, "That email and password do not match."], [/already registered/i, "That email already has an account. Log in instead."], [/not confirmed/i, "Confirm your email first. Open the link we sent you."], [/rate limit|security purposes/i, "Too many attempts. Wait a few minutes and try again."], [/check constraint/i, "One of the fields is too short or too long."], [/fetch|network/i, "Cannot reach WARLINK. Check your internet connection."]];
export const say = (e: unknown) => { const m = String((e as { message?: string })?.message ?? e); return FRIENDLY.find(([r]) => r.test(m))?.[1] ?? m; };
export async function call<T>(fn: string, args: Record<string, unknown> = {}): Promise<T> { const { data, error } = await db().rpc(fn, args); if (error) throw new Error(error.message); return data as T; }
export async function access(body: Record<string, unknown>) { const { data, error } = await db().functions.invoke("access", { body }); if (error) { const r = await (error as { context?: Response }).context?.json?.().catch(() => null); throw new Error(r?.error ?? r?.denied ?? error.message); } return data; }

export type Peer = { dev: string; state: string; path: "direct" | "relay" | null; ping: number | null; jitter: number | null; loss: number | null };
export type Device = { id: string; name: string; ip: string; online: boolean; state: string; nat: string | null; peers: Peer[]; seen: string };
export type Member = { id: string; name: string; role: "owner" | "member"; status: "active" | "pending"; devices: Device[] };
export type Room = { me: string; owner: boolean; id: string; code: string; name: string; description: string; max_members: number; auto_approve: boolean; host: string | null; members: Member[] };
export type Dash = { name: string; networks: { code: string; name: string; description: string; role: string; status: string; max_members: number; members: number; requests: number; online: number; last_used: string | null }[]; friends: { name: string; network: string; code: string }[]; devices: { id: string; name: string; os: string; version: string; last_seen: string; connected_to: string | null }[] };
