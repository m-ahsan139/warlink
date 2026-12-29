"use client";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { call, say } from "@/lib/supabase";
import { Page, Problem, useAction } from "@/components/ui";
type Preview = { code: string; name: string; owner: string; members: number; max_members: number; status: string | null } | null;
function Join() { const code = decodeURIComponent(String(useParams().code)).toUpperCase(), token = useSearchParams().get("i"), router = useRouter(), a = useAction(), [n, setN] = useState<Preview>(), [bad, setBad] = useState<string>();
  useEffect(() => { call<Preview>("preview_network", { p_code: code }).then((x) => { setN(x); if (x?.status === "active") router.replace(`/network/${x.code}`); }, (e) => setBad(say(e))); }, [code, router]);
  return <div className="mx-auto max-w-lg py-8">{bad ? <Problem>{bad}</Problem> : n === undefined ? <p className="text-ash">Looking for {code}</p> : n === null ? <><h1 className="text-4xl">No network has that ID</h1><p className="mt-3 text-ash">Check {code} with the friend who sent it. The network may also have been deleted.</p><Link href="/dashboard" className="btn mt-6">Back to my networks</Link></> :
    <div className="cut bg-plate p-7"><p className="text-ash">{n.owner} invited you to</p><h1 className="mt-1 text-5xl">{n.name}</h1><p className="mt-3 text-ash">{n.code}, {n.members} of {n.max_members} players</p>{n.status === "pending" ? <p className="mt-6 border-l-4 border-sand bg-pit p-4">Your request was sent. {n.owner} has to approve it. Install the Windows app while you wait.</p> : <button className="btn go big cut mt-6 w-full" disabled={a.busy} onClick={() => a.run(async () => { const s = await call<string>("join_network", { p_code: n.code, p_token: token }); if (s === "active") router.replace(`/network/${n.code}`); else setN({ ...n, status: s }); })}>Join network</button>}<div className="mt-4"><Problem>{a.error}</Problem></div><Link href="/download" className="mt-4 inline-block underline">Download the Windows app</Link></div>}</div>; }
export default function P() { return <Page><Suspense><Join /></Suspense></Page>; }
