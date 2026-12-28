import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Endpoint Artifact Intelligence Dashboard",
  description:
    "DFIR dashboard: Windows endpoint artifacts parsed into a searchable investigation timeline.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-ink font-sans text-fg antialiased">
        {children}
      </body>
    </html>
  );
}
