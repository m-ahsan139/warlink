import { Suspense } from "react";
import { AuthForm } from "@/components/auth-form";
export const metadata = { title: "Reset password" };
export default function P() { return <Suspense><AuthForm kind="reset" /></Suspense>; }
