"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { db } from "@/lib/supabase";
import { Label, Logo, Problem, useAction } from "./ui";
export function AuthForm({ kind }: { kind: "login" | "signup" | "reset" }) {
  const q = useSearchParams(), a = useAction(), [sent, setSent] = useState<string>(); const raw = q.get("next") ?? "/dashboard", next = /^\/(?![/\\])/.test(raw) ? raw : "/dashboard"; const keep = next === "/dashboard" ? "" : `?next=${encodeURIComponent(next)}`;
  const submit = (e: React.FormEvent<HTMLFormElement>) => { e.preventDefault(); const f = new FormData(e.currentTarget), email = String(f.get("email")).trim(), password = String(f.get("password") ?? ""); a.run(async () => { const back = (to: string) => `${location.origin}/auth/callback?next=${encodeURIComponent(to)}`, s = db().auth;
    if (kind === "reset") { const { error } = await s.resetPasswordForEmail(email, { redirectTo: back("/password") }); if (error) throw error; return setSent("If that email has an account, a link to set a new password is on its way."); }
    if (kind === "signup") { const { data, error } = await s.signUp({ email, password, options: { data: { display_name: String(f.get("name")).trim() }, emailRedirectTo: back(next) } }); if (error) throw error; if (!data.session) return setSent("Almost done. Open the link in the email we sent you to confirm your account."); }
    else { const { error } = await s.signInWithPassword({ email, password }); if (error) throw error; }
    location.assign(next); }); };
  return <main className="grid flex-1 place-items-center px-4 py-10"><div className="w-full max-w-sm"><Logo /><h1 className="mb-6 mt-8 text-4xl">{{ login: "Log in", signup: "Create your account", reset: "Reset your password" }[kind]}</h1>
    {sent ? <p className="border-l-4 border-olive bg-plate p-4">{sent}</p> : <form onSubmit={submit} className="space-y-4">{q.get("problem") && <Problem>That link has expired or was already used. Try again.</Problem>}
      {kind === "signup" && <Label name="Player name" hint="What your squad sees."><input className="field" name="name" required minLength={2} maxLength={24} autoComplete="nickname" /></Label>}
      <Label name="Email"><input className="field" name="email" type="email" required autoComplete="email" /></Label>{kind !== "reset" && <Label name="Password" hint={kind === "signup" ? "At least 8 characters." : undefined}><input className="field" name="password" type="password" required minLength={kind === "signup" ? 8 : 1} autoComplete={kind === "signup" ? "new-password" : "current-password"} /></Label>}
      <Problem>{a.error}</Problem><button className="btn go big cut w-full" disabled={a.busy}>{{ login: "Log in", signup: "Create account", reset: "Send reset link" }[kind]}</button></form>}
    <p className="mt-6 flex justify-between text-ash">{kind === "login" ? <><Link className="underline" href={`/signup${keep}`}>Create an account</Link><Link className="underline" href="/reset">Forgot password</Link></> : <Link className="underline" href={`/login${keep}`}>Back to log in</Link>}</p></div></main>;
}
