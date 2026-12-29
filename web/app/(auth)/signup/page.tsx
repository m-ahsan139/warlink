import { Suspense } from "react";
import { AuthForm } from "@/components/auth-form";
export const metadata = { title: "Get started" };
export default function P() { return <Suspense><AuthForm kind="signup" /></Suspense>; }
