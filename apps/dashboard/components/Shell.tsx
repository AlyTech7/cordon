"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

const NAV = [
  { href: "/", label: "Overview" },
  { href: "/traffic", label: "Live Traffic" },
  { href: "/hitl", label: "HITL Queue" },
  { href: "/mcp", label: "MCP Trust" },
  { href: "/policy", label: "Policy Studio" },
  { href: "/arena", label: "Red-Team Arena" },
  { href: "/audit", label: "Audit Chain" },
];

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  return (
    <div className="min-h-screen grid grid-cols-[200px_minmax(0,1fr)]">
      <aside className="border-r border-line bg-panel px-4 py-5">
        <div className="text-accent text-sm tracking-[0.2em] uppercase">Cordon</div>
        <div className="text-mute text-xs mt-1">SOC Console</div>
        <nav className="mt-8 flex flex-col gap-1">
          {NAV.map((item) => {
            const active = pathname === item.href || (item.href !== "/" && pathname.startsWith(item.href));
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`px-2 py-1.5 text-sm border ${
                  active ? "border-accent text-accent" : "border-transparent text-mute hover:text-white"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
      </aside>
      <main className="p-5">{children}</main>
    </div>
  );
}
