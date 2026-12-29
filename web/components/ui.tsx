"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Copy, LogOut, X } from "lucide-react";
import { db, say } from "@/lib/supabase";

export const Mark = () => <svg viewBox="0 0 32 32" className="size-7" aria-hidden="true"><path d="M3 5h26v16l-7 7H3z" fill="#a9b665" /><path d="M8 11l3.6 10L16 13l4.4 8L24 11" fill="none" stroke="#0d0e0a" strokeWidth="2.6" /></svg>;
export const Logo = () => <Link href="/" className="cond flex items-center gap-2.5 text-2xl"><Mark />WARLINK</Link>;

export function Header() {
  const [user, setUser] = useState<boolean>(); const router = useRouter();
  useEffect(() => { const { data } = db().auth.onAuthStateChange((_e, s) => setUser(!!s)); return () => data.subscription.unsubscribe(); }, []);
  return <header className="border-b border-seam bg-pit"><nav className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 sm:gap-x-5 sm:px-6"><Logo /><span className="flex-1" />
    <Link href="/guide" className="hidden text-ash hover:text-bone sm:block">Play guide</Link><Link href="/download" className="hidden text-ash hover:text-bone sm:block">Download</Link>
    {user === false && <><Link href="/login" className="text-ash hover:text-bone">Log in</Link><Link href="/signup" className="btn go">Get started</Link></>}
    {user && <><Link href="/dashboard" className="text-ash hover:text-bone"><span className="hidden sm:inline">My networks</span><span className="sm:hidden">Networks</span></Link><Link href="/account" className="text-ash hover:text-bone">Account</Link><button className="text-ash hover:text-bone" aria-label="Log out" title="Log out" onClick={async () => { await db().auth.signOut(); router.push("/"); router.refresh(); }}><LogOut className="size-5" /></button></>}
  </nav></header>;
}
export const Footer = () => <footer className="border-t border-seam bg-pit text-sm text-ash"><div className="mx-auto flex max-w-6xl flex-wrap justify-between gap-3 px-4 py-6 sm:px-6"><p>WARLINK is an independent project, not connected with Activision or the Call of Duty brand.</p><p className="flex gap-4"><Link href="/guide">Play guide</Link><Link href="/download">Download</Link><a href="https://github.com/m-ahsan139/warlink">Source code</a></p></div></footer>;
export const Page = ({ children }: { children: ReactNode }) => <><Header /><main className="mx-auto w-full max-w-6xl px-4 py-8 sm:px-6">{children}</main></>;

export function CopyButton({ text, label, className = "btn" }: { text: string; label: string; className?: string }) {
  const [ok, set] = useState(false);
  return <button className={className} onClick={async () => { try { await navigator.clipboard.writeText(text); } catch { return; } set(true); setTimeout(() => set(false), 1800); }}>{ok ? <Check /> : <Copy />}{ok ? "Copied" : label}</button>;
}
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const r = useRef<HTMLDialogElement>(null); useEffect(() => { const d = r.current; d?.showModal(); return () => d?.close(); }, []);
  return <dialog ref={r} className="cut" onClose={onClose} onCancel={onClose}><div className="mb-4 flex items-start justify-between gap-4"><h2 className="text-2xl">{title}</h2><button aria-label="Close" onClick={onClose}><X className="size-6 text-ash" /></button></div>{children}</dialog>;
}
export const Problem = ({ children }: { children?: ReactNode }) => children ? <p role="alert" className="border-l-4 border-rust bg-pit px-3 py-2 text-[15px]">{children}</p> : null;
export const Label = ({ name, hint, children }: { name: string; hint?: string; children: ReactNode }) => <label className="block"><span className="mb-1 block font-semibold">{name}</span>{children}{hint && <span className="mt-1 block text-sm text-ash">{hint}</span>}</label>;
/** Runs an action, shows that it is running, and keeps its error. */
export function useAction() { const [busy, setBusy] = useState(false), [error, setError] = useState<string>();
  return { busy, error, setError, run: async (f: () => Promise<unknown>) => { setBusy(true); setError(undefined); try { await f(); return true; } catch (e) { setError(say(e)); return false; } finally { setBusy(false); } } }; }
