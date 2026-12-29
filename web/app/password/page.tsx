"use client";
import { db } from "@/lib/supabase";
import { Label, Logo, Problem, useAction } from "@/components/ui";
export default function Password() { const a = useAction();
  return <main className="grid flex-1 place-items-center px-4"><form className="w-full max-w-sm space-y-4" onSubmit={(e) => { e.preventDefault(); const p = String(new FormData(e.currentTarget).get("password")); a.run(async () => { const { error } = await db().auth.updateUser({ password: p }); if (error) throw error; location.assign("/dashboard"); }); }}><Logo /><h1 className="text-4xl">Set a new password</h1><Label name="New password" hint="At least 8 characters."><input className="field" name="password" type="password" minLength={8} required autoComplete="new-password" /></Label><Problem>{a.error}</Problem><button className="btn go big cut w-full" disabled={a.busy}>Save password</button></form></main>; }
